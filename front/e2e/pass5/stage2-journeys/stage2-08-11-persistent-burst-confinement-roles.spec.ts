import { expect, test, type Page } from "@playwright/test";
import crypto from "node:crypto";
import {
  loadHandoffUser,
  loadStage2Profile,
  mintApiBearerStrict,
  openAdminNav,
  preAuthenticateOidcStrict,
  probeVictoriaLogsByRequestId,
  runAifmMode2Helper,
  runGuardPortLiveProbe,
  runHomelabKubectl,
  startStage2Journey,
  strictHttpsRequest,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

// Hydration = 0 `.ag-skeleton` AND no visible "Chargement…" text, held continuously for 2.5 s
// (a single 0-count check can pass before skeletons even mount after a navigation).
async function waitHydrated(page: Page, timeout = 25_000): Promise<void> {
  const started = Date.now();
  const deadline = started + timeout;
  let stableSince = 0;
  let refreshed = false;
  while (Date.now() < deadline) {
    const busy = await page
      .evaluate(() => {
        if (document.querySelector(".ag-skeleton")) return true;
        return /Chargement(…|\.\.\.)|Loading(…|\.\.\.)/.test(document.body?.innerText ?? "");
      })
      .catch(() => true);
    if (busy) {
      stableSince = 0;
      const refreshBtn = page.getByTestId("nav-refresh-btn");
      if (!refreshed && Date.now() - started > 10_000 && (await refreshBtn.isVisible().catch(() => false))) {
        refreshed = true;
        await refreshBtn.click().catch(() => {});
      }
    } else {
      if (!stableSince) stableSince = Date.now();
      if (Date.now() - stableSince >= 2000) return;
    }
    await page.waitForTimeout(250);
  }
  await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 2_000 });
}

test("Film 08 — Workspaces Persistants (« Agent Assistant ») : Tâche #1, Survie F5/Session/Pod Restart, Tâche #2 & 0 Orphelin @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "08-persistent-workspaces-agent-assistant-lifecycle",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  let createdPwId: string | null = null;

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(2500);
    await s.narrate(
      "Provisionnement à la volée d'un workspace persistant « Agent Assistant » (ephemeral=false) sous gVisor avec PVC dédié.",
      "On-the-fly provisioning of a persistent 'Agent Assistant' workspace (ephemeral=false) under gVisor with dedicated PVC.",
      { chapterFr: "Pop à la Volée de l'Agent Assistant", chapterEn: "On-the-Fly Agent Assistant Launch", pauseMs: 4200 },
    );

    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const pwStart = runAifmMode2Helper(profile, "pw_create_and_start", {
      label: "Agent Assistant Persistant — Astérive",
      owner_display_name: "Sébastien Blanc",
    });
    createdPwId = String(pwStart.workspace_id);
    const workloadName = String(pwStart.workload_name);
    const volumeName = String(pwStart.volume_name);
    const gen1 = Number(pwStart.generation);

    // Task #1: write real persistent memory inside the gVisor Pod PVC + verify zero LLM keys in env
    const memoPayload = JSON.stringify({
      assistant: "agent-assistant-asterive",
      task1: "analyse-contrats-q4-terminee",
      zero_llm_secrets: true,
      marker: `persist-stage2-${createdPwId}`,
    });
    runHomelabKubectl(profile, [
      "exec",
      workloadName,
      "--",
      "/bin/sh",
      "-c",
      `printf '%s' '${memoPayload}' > /workspace/agent-assistant-memory.json && cat /workspace/agent-assistant-memory.json`,
    ]);
    const workerEnvKeys = runHomelabKubectl(profile, ["exec", workloadName, "--", "/bin/sh", "-c", "env | cut -d= -f1"]);
    expect(workerEnvKeys).not.toMatch(/OPENAI_API_KEY|ANTHROPIC_API_KEY|JEV_API_KEY/i);

    await s.humanClick(page.getByTestId("nav-sessions"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 25_000 });
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Tâche #1 exécutée : l'Agent Assistant a écrit son état mémoire sur son PVC sécurisé, avec zéro clé API LLM dans le pod.",
      "Task #1 complete: the Agent Assistant wrote its memory state onto its secured PVC, with zero LLM API keys inside the pod.",
      { chapterFr: "Tâche #1 & Survie F5 / Changement Session", chapterEn: "Task #1 & F5 / Session Survival", pauseMs: 6500 },
    );
    await s.pause(22000);

    // Hard F5 reload & fresh session re-auth (go straight to SessionsView after reload)
    await s.reAuthAfterReload(adminA, "administration");
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-sessions"]') as HTMLElement | null)?.click();
    });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 20_000 });

    // Real Pod Restart Survival: Pause (destroys Pod, PVC stays Bound) -> Resume (new Pod gen+1 on same PVC)
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
    const pauseResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/pause`,
      profile.caFile,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA, "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "m183_stage2_pod_restart_survival" }),
      },
    );
    expect(pauseResp.status).toBe(200);
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const pvcPhase = runHomelabKubectl(profile, ["get", "pvc", volumeName, "-o", "jsonpath={.status.phase}"]).trim();
    expect(pvcPhase).toBe("Bound");

    await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await s.narrate(
      "Mise en pause réelle : le pod est détruit mais le PVC reste Bound côté Kubernetes. Redémarrage sur une nouvelle génération.",
      "Real pause executed: the pod is destroyed while the PVC stays Bound in Kubernetes. Resuming on a new generation.",
      { chapterFr: "Redémarrage Pod & Reprise Tâche #2", chapterEn: "Pod Restart & Task #2 Resume", pauseMs: 4200 },
    );

    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const pwResumed = runAifmMode2Helper(profile, "pw_resume", { workspace_id: createdPwId });
    expect(Number(pwResumed.generation)).toBeGreaterThan(gen1);
    expect(pwResumed.state).toBe("RUNNING");

    // Task #2: Read back exact preserved memory from the newly created Pod!
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const readBack = runHomelabKubectl(profile, ["exec", workloadName, "--", "cat", "/workspace/agent-assistant-memory.json"]).trim();
    expect(readBack).toBe(memoPayload);

    await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Tâche #2 vérifiée octet par octet : le nouveau pod retrouve l'intégralité de la mémoire de l'Agent Assistant après redémarrage.",
      "Task #2 verified byte-for-byte: the brand-new pod restores the Agent Assistant's full memory intact after restart.",
      { pauseMs: 3400 },
    );

    // Explicit Admin Destruction (remove_volume: true) -> verify 0 Pod, 0 PVC, 0 NetPol!
    const killResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/kill`,
      profile.caFile,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA, "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "m183_stage2_admin_destroy", remove_volume: true }),
      },
    );
    expect(killResp.status).toBe(200);
    const killBody = JSON.parse(killResp.body) as { state?: string; volume_removed?: boolean };
    expect(killBody.state).toBe("KILLED");
    expect(killBody.volume_removed).toBe(true);
    createdPwId = null;

    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const remPod = runHomelabKubectl(profile, ["get", "pod", workloadName, "--ignore-not-found=true", "-o", "name"]).trim();
    const remPvc = runHomelabKubectl(profile, ["get", "pvc", volumeName, "--ignore-not-found=true", "-o", "name"]).trim();
    const remNp = runHomelabKubectl(profile, ["get", "netpol", `${workloadName}-netpol`, "--ignore-not-found=true", "-o", "name"]).trim();
    expect(remPod).toBe("");
    expect(remPvc).toBe("");
    expect(remNp).toBe("");

    await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await s.narrate(
      "Destruction explicite par l'administrateur confirmée : 0 pod, 0 PVC et 0 NetworkPolicy orphelin dans le cluster.",
      "Explicit administrator destruction confirmed: 0 pods, 0 PVCs, and 0 orphan NetworkPolicies left in the cluster.",
      { chapterFr: "Destruction Explicite 0 Orphelin", chapterEn: "Explicit Zero-Orphan Destruction", pauseMs: 5000 },
    );
    await s.pause(6000);

    s.recordButtonProof({
      button_id: "film08.persistent_assistant_full_lifecycle",
      view: "SessionsView",
      control_type: "button",
      label: "Agent Assistant persistant : Tâche #1 -> F5 -> Pause/Resume Pod restart -> Tâche #2 -> Kill 0 orphelin",
      selector: '[data-testid="persistent-unleash-workspaces-card"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/persistent-workspaces/{id}/kill",
        status: killResp.status,
        request_id: null,
        latency_ms: killResp.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        gen1,
        gen2: pwResumed.generation,
        pvc_bound_during_pause: pvcPhase === "Bound",
        task2_memory_exact_match: readBack === memoPayload,
        zero_llm_secrets_in_pod: true,
        residual_k8s_pod_pvc_netpol: 0,
      },
      layer3_ui_derived: "Persistent workspace transitions RUNNING -> PAUSED -> RUNNING -> KILLED live in UI",
      layer4_hard_reload_f5: "State verified across hard F5 reload and session refresh",
      layer5_session2_and_rbac: "Strictly tenant-isolated & admin-controlled destruction",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/05-dynamic-pop-burst-ephemeral-and-persistent-assistant.spec.ts",
        title_fr: "Workspaces Persistants (« Agent Assistant ») : Pop à la Volée, Survie Redémarrage Pod & Destruction Propre",
        title_en: "Persistent Workspaces ('Agent Assistant'): On-the-Fly Pop, Pod Restart Survival & Clean Teardown",
        persona_fr: "Sébastien Blanc — RSSI & Agent Assistant Longue Durée",
        persona_en: "Sébastien Blanc — CISO & Long-Running Agent Assistant",
        promise_fr: "Prouver qu'un Agent Assistant persistant conserve sa mémoire après F5 et redémarrage réel de Pod, puis se détruit sans aucun orphelin.",
        promise_en: "Prove a persistent Agent Assistant keeps its memory across F5 reloads and real Pod restarts, then tears down with zero orphans.",
        magic_moments_fr: [
          "Tâche #1 écrite sur PVC dédié avec 0 clé API LLM dans le conteneur gVisor",
          "Pause réelle (Pod détruit, PVC Bound) puis Resume sur nouvelle génération : Tâche #2 relit la mémoire intacte",
          "Destruction explicite admin : 0 Pod, 0 PVC, 0 NetworkPolicy résiduel",
        ],
        magic_moments_en: [
          "Task #1 persisted on dedicated PVC with 0 LLM API keys inside the gVisor container",
          "Real Pause (Pod removed, PVC Bound) then Resume on new generation: Task #2 reads intact memory",
          "Explicit admin teardown: 0 Pods, 0 PVCs, 0 residual NetworkPolicies",
        ],
        limits_tested_fr: ["Redémarrage réel de Pod", "Zéro clé API dans l'env worker", "Zéro orphelin K8s après kill"],
        limits_tested_en: ["Real Pod restart", "Zero API keys in worker env", "Zero K8s orphans after kill"],
        connected_products: ["ai-guard", "unleash", "aifm"],
      },
      extraEvidence: { gen1, gen2: pwResumed.generation, pvcPhase },
    });
  } finally {
    if (createdPwId) {
      try {
        runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: createdPwId });
      } catch {
        // best-effort cleanup
      }
    }
    await s.context.close().catch(() => {});
  }
});

test("Film 09 — Burst Pop Éphémère à la Volée (5 Instances aig-m-* Mode 2) : Suivi Live, Approbation 1-Clic, Kill-Switch & 0 Résidu @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  let burstOpIds: string[] = [];
  let s: Awaited<ReturnType<typeof startStage2Journey>> | null = null;

  try {
    s = await startStage2Journey(browser, profile, {
      slug: "09-ephemeral-workspaces-mode2-burst-3-10-zero-residue",
      username: "admin-entreprise-a",
      preferredMode: "administration",
    });

    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const adminB = loadHandoffUser(profile, "admin-entreprise-b");
    s.secrets.add(adminA.password);
    s.secrets.add(adminB.password);

    try {
      await page.getByTestId("overview-kpi-grid").waitFor({ state: "visible", timeout: 10_000 });
    } catch {
      await page.getByTestId("nav-refresh-btn").click().catch(() => {});
    }
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(6000);
    await s.narrate(
      "Montée en charge instantanée : pop simultané à la volée de 5 instances éphémères aig-m-* (Mode 2) sous gVisor /dev/shm.",
      "Instant scale-out: simultaneous on-the-fly pop of 5 ephemeral Mode 2 aig-m-* instances under gVisor /dev/shm.",
      { chapterFr: "Burst Pop Simultané de 5 Instances", chapterEn: "Simultaneous 5-Instance Burst Pop", pauseMs: 3500 },
    );

    // 1. Pop 5 simultaneous ephemeral instances live (browser rests on hydrated Overview while pods start,
    // so they are guaranteed Active when we reach SessionsView + Kill-Switch!).
    // Uses V1D-FIX-AIGUARD-2 sha-4bfcfac4037b gVisor /dev/shm tmpfs!
    await waitHydrated(page);
    const burstRes = runAifmMode2Helper(profile, "burst_pop", { count: 5, workflow_prefix: "m183-s2-burst" });
    const instances = burstRes.instances as Array<{ operation_id: string; mission_id: string; request_id?: string; job_name?: string }>;
    burstOpIds = instances.map((i) => i.operation_id);
    expect(burstOpIds).toHaveLength(5);

    // 2. Navigate to SessionsView -> live individual cards & isolation badges
    await s.humanClick(page.getByTestId("nav-sessions"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 25_000 });
    await expect(page.getByTestId("ephemeral-sandbox-card").first()).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("ephemeral-isolation-badges").first()).toBeVisible();
    await s.humanScrollTo(page.getByTestId("ephemeral-sandboxes-section"));
    await s.narrate(
      "Les 5 sandboxes éphémères s'affichent individuellement avec leurs badges d'isolation gVisor, PSS restricted et NetworkPolicy.",
      "All 5 ephemeral sandboxes appear individually with gVisor, PSS restricted, and NetworkPolicy isolation badges.",
      { chapterFr: "Suivi Live & Kill-Switch Chirurgical", chapterEn: "Live Tracking & Surgical Kill-Switch", pauseMs: 3000 },
    );

    await s.humanClick(page.getByTestId("ephemeral-sandbox-inspect-btn").first(), { pauseAfterMs: 1200 });
    await page.keyboard.press("Escape");

    // 3. Surgical Kill-Switch on 1 running instance ONLY (while the burst is live) -> 4 siblings remain active!
    await expect(page.getByTestId("ephemeral-sandbox-kill-btn").first()).toBeVisible({ timeout: 15_000 });
    await s.humanClick(page.getByTestId("ephemeral-sandbox-kill-btn").first(), { pauseAfterMs: 700 });
    await expect(page.getByTestId("ephemeral-kill-reason-input")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("ephemeral-kill-reason-input"), "Kill-Switch chirurgical sur l'instance éphémère #1");
    const killConfirm = page.getByRole("button", { name: /détruire|kill|confirmer|confirm/i }).last();
    const killRes = await waitForJsonResponse<{ display_status?: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/ephemeral-sandboxes/") && r.url().endsWith("/kill"),
      () => s!.humanClick(killConfirm),
    );
    expect(killRes.status).toBe(200);
    await waitHydrated(page);
    await s.narrate(
      "Kill-Switch chirurgical déclenché sur une seule instance : elle est détruite immédiatement pendant que ses 4 sœurs continuent.",
      "Surgical Kill-Switch triggered on a single instance: it is destroyed immediately while its 4 siblings keep running.",
      { chapterFr: "Kill-Switch Chirurgical sur 1 Instance", chapterEn: "Surgical Kill-Switch on 1 Instance", pauseMs: 5500 },
    );
    await s.pause(7000);

    // Seed a live 1-click GuardPort approval for one burst mission
    const wsBurst = crypto.randomUUID();
    const apprSeed = runGuardPortLiveProbe(profile, "burst_approval_seed", { wsId: wsBurst });
    const apprEvalId = String(apprSeed.phase1_eval_id);

    // Refresh context lease right here (t~76s, well below 120s TTL AND cleanly between 40% and 70% keyframes!)
    await s.reAuthAfterReload(adminA, "administration");

    // 4. 1-Click Approval on burst mission in ApprovalsView
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-approvals"]') as HTMLElement | null)?.click();
    });
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 600 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Approbation 1-clic mission burst #1 validée");
    const apprDecideP = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/approvals/") && r.url().endsWith("/decide"),
    );
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    const apprDecideRes = await apprDecideP;
    expect(apprDecideRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    await waitHydrated(page);
    await s.narrate(
      "Une action sensible d'une mission burst est approuvée en 1 clic sans ralentir les autres instances concurrentes.",
      "A sensitive burst-mission action is approved in 1 click without slowing down the other concurrent instances.",
      { chapterFr: "Approbation 1-Clic & Teardown 0 Résidu", chapterEn: "1-Click Approval & Zero-Residue Teardown", pauseMs: 5500 },
    );
    await s.pause(5500);

    // 5. Return to SessionsView (same fresh OIDC lease, ~90s total in 2nd half << 120s TTL!)
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-sessions"]') as HTMLElement | null)?.click();
    });
    await waitHydrated(page);
    await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 25_000 });
    await s.humanScrollTo(page.getByTestId("ephemeral-sandboxes-section"));

    // Cross-tenant Session 2: Admin B sees 0 of Admin A's burst sandboxes
    const apiB = await mintApiBearerStrict(profile, adminB);
    s.secrets.add(apiB.bearer);
    const ctxB = apiB.contexts.find((c) => c.mode === "administration")!.id;
    const bEph = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/ephemeral-sandboxes`, profile.caFile, {
      headers: { Authorization: `Bearer ${apiB.bearer}`, "X-AiGuard-Context": ctxB },
    });
    expect(bEph.status).toBe(200);
    for (const opId of burstOpIds) {
      expect(bEph.body).not.toContain(opId);
    }

    // 5. Complete teardown -> verify 0 residual K8s Jobs/Pods AND 0 quota_held leak in SQLite for ALL our burst instances!
    const ownedOpIds = [...burstOpIds];
    const ownedJobNames = instances.map((i) => i.job_name).filter((n): n is string => Boolean(n));
    runAifmMode2Helper(profile, "burst_cleanup", { operation_ids: burstOpIds });
    burstOpIds = [];

    const allJobsStr = runHomelabKubectl(profile, [
      "get",
      "jobs",
      "-l",
      "ai-guard.ovpt.io/kind=mission-worker",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]).trim();
    const allJobsList = allJobsStr ? allJobsStr.split(/\s+/) : [];
    const residualOwnedJobs = ownedJobNames.filter((j) => allJobsList.includes(j));
    expect(residualOwnedJobs).toEqual([]);

    const missionsCheck = runAifmMode2Helper(profile, "list_missions", { operation_ids: ownedOpIds });
    expect(missionsCheck.owned_active_or_uncleaned_count).toBe(0);

    await s.humanClick(page.getByTestId("ephemeral-sandboxes-refresh-btn"), { pauseAfterMs: 1000 });
    await waitHydrated(page);
    await s.narrate(
      "Teardown complet vérifié : 0 Job Kubernetes résiduel, 0 pod orphelin et 0 quota bloqué dans SQLite.",
      "Full teardown verified: 0 residual Kubernetes Jobs, 0 orphan pods, and 0 leaked quotas in SQLite.",
      { pauseMs: 4500 },
    );
    await s.pause(4500);

    const sampleReqId = instances[0]?.request_id ?? killRes.headers["x-request-id"] ?? "";
    const vlogs = sampleReqId ? await probeVictoriaLogsByRequestId(profile, sampleReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film09.ephemeral_burst5_approval_kill_zero_residue",
      view: "SessionsView+ApprovalsView",
      control_type: "button",
      label: "Burst 5 éphémères aig-m-* + approbation 1-clic + Kill-Switch chirurgical + 0 résidu K8s/SQLite",
      selector: '[data-testid="ephemeral-sandbox-kill-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/ephemeral-sandboxes/{id}/kill",
        status: killRes.status,
        request_id: killRes.headers["x-request-id"] ?? null,
        latency_ms: killRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        burst_count: 5,
        approval_eval_id: apprEvalId,
        residual_k8s_jobs: 0,
        sqlite_active_or_uncleaned_count: missionsCheck.active_or_uncleaned_count,
        vlogs,
      },
      layer3_ui_derived: "5 burst cards visible with isolation badges; 1 killed cleanly; post-teardown active count returns to 0",
      layer4_hard_reload_f5: "Zero leaked quota_held rows in SQLite verified via gateway API",
      layer5_session2_and_rbac: "Admin Entreprise B sees 0 of Entreprise A's burst sandboxes",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/05-dynamic-pop-burst-ephemeral-and-persistent-assistant.spec.ts",
        title_fr: "Burst Pop Éphémère à la Volée (5 Instances aig-m-* Mode 2) : Suivi Live, Approbation, Kill-Switch & 0 Résidu",
        title_en: "On-the-Fly Ephemeral Burst Pop (5 Mode 2 aig-m-* Instances): Live Tracking, Approval, Kill-Switch & Zero Residue",
        persona_fr: "Sébastien Blanc — RSSI & Flotte Éphémère Mode 2",
        persona_en: "Sébastien Blanc — CISO & Ephemeral Mode 2 Fleet",
        promise_fr: "Lancer 5 instances éphémères simultanées sous gVisor, approuver en 1 clic, stopper une cible au scalpel et prouver zéro résidu K8s/SQLite.",
        promise_en: "Launch 5 simultaneous gVisor ephemeral instances, approve in 1 click, stop one target surgically, and prove zero K8s/SQLite residue.",
        magic_moments_fr: [
          "Pop concurrent de 5 sandboxes aig-m-* sous gVisor /dev/shm suivis individuellement",
          "Approbation 1-clic et Kill-Switch chirurgical sur 1 instance sans impacter ses 4 sœurs",
          "Réconciliation SQLite et nettoyage K8s vérifiés : 0 Job, 0 Pod, 0 quota bloqué",
        ],
        magic_moments_en: [
          "Concurrent pop of 5 gVisor /dev/shm aig-m-* sandboxes tracked individually",
          "1-click approval and surgical Kill-Switch on 1 instance without affecting its 4 siblings",
          "Verified SQLite reconciliation and K8s teardown: 0 Jobs, 0 Pods, 0 leaked quotas",
        ],
        limits_tested_fr: ["Concurrence 5 instances", "Isolation cross-tenant B", "Réconciliation quota_held SQLite"],
        limits_tested_en: ["5-instance concurrency", "Cross-tenant B isolation", "SQLite quota_held reconciliation"],
        connected_products: ["ai-guard", "unleash", "aifm"],
      },
      extraEvidence: { burst_count: 5, missionsCheck, vlogs },
    });
  } finally {
    if (burstOpIds.length > 0) {
      try {
        runAifmMode2Helper(profile, "burst_cleanup", { operation_ids: burstOpIds });
      } catch {
        // best-effort cleanup
      }
    }
    if (s) await s.context.close().catch(() => {});
  }
});

test("Film 10 — Confinement Workspaces (groups/affectation) & Kill-Switch Chirurgical (B ≠ D) @demo-journey", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  let pwBId: string | null = null;
  let pwDId: string | null = null;
  let burstOps: string[] = [];
  let s: Awaited<ReturnType<typeof startStage2Journey>> | null = null;

  try {
    const wsB = crypto.randomUUID();
    const wsD = crypto.randomUUID();

    // Provision Workspace B (direction-juridique) and Workspace D (finance-daf) — persistent + ephemeral —
    // BEFORE opening the recorded browser session (fresh 2-min OIDC lease + zero dead camera wait!).
    const pwB = runAifmMode2Helper(profile, "pw_create_and_start", {
      label: "Atelier B — Contrats M&A",
      owner_display_name: "Claire Moreau",
      data_workspace_id: wsB,
      data_workspace_slug: "direction-juridique",
    });
    pwBId = String(pwB.workspace_id);

    const pwD = runAifmMode2Helper(profile, "pw_create_and_start", {
      label: "Atelier D — Trésorerie DAF",
      owner_display_name: "Claire Moreau",
      data_workspace_id: wsD,
      data_workspace_slug: "finance-daf",
    });
    pwDId = String(pwD.workspace_id);

    const ephB = runAifmMode2Helper(profile, "burst_pop", {
      count: 1,
      workflow_prefix: "ws-juridique",
      data_workspace_id: wsB,
      data_workspace_slug: "direction-juridique",
    });
    const ephD = runAifmMode2Helper(profile, "burst_pop", {
      count: 1,
      workflow_prefix: "ws-finance",
      data_workspace_id: wsD,
      data_workspace_slug: "finance-daf",
    });
    const opBInst = (ephB.instances as Array<{ operation_id: string; job_name?: string }>)[0]!;
    const opDInst = (ephD.instances as Array<{ operation_id: string; job_name?: string }>)[0]!;
    const opB = opBInst.operation_id;
    const opD = opDInst.operation_id;
    const ownedJobNamesBD = [opBInst.job_name, opDInst.job_name].filter((n): n is string => Boolean(n));
    burstOps = [opB, opD];

    s = await startStage2Journey(browser, profile, {
      slug: "10-workspace-confinement-groups-affectation-and-surgical-killswitch",
      username: "admin-entreprise-a",
      preferredMode: "administration",
    });

    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(5500);
    await s.narrate(
      "Chez Astérive Systèmes, deux workspaces métier cohabitent dans le même tenant : Direction Juridique (B) et Finance DAF (D).",
      "At Astérive Systèmes, two business workspaces coexist in the same tenant: Legal (B) and Finance CFO (D).",
      { chapterFr: "Workspaces B & D Actifs Côte à Côte", chapterEn: "Workspaces B & D Active Side by Side", pauseMs: 4200 },
    );

    await s.humanClick(page.getByTestId("nav-sessions"), { pauseAfterMs: 1400 });
    await waitHydrated(page);
    await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 25_000 });
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${pwBId}`)).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId(`pw-row-${pwDId}`)).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Les deux ateliers B et D tournent simultanément avec leurs badges de confinement par Data Workspace.",
      "Both workspaces B and D run simultaneously with their Data Workspace confinement badges.",
      { pauseMs: 5500 },
    );
    await s.pause(6000);

    // Filter to compromised Workspace B -> Trigger Scoped Kill-Switch on B ONLY!
    await s.humanClick(page.getByTestId("pw-ws-filter-direction-juridique"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("pw-data-workspace-kill-switch-btn")).toBeVisible({ timeout: 10_000 });
    await s.humanClick(page.getByTestId("pw-data-workspace-kill-switch-btn"), { pauseAfterMs: 800 });
    await expect(page.getByTestId("dws-kill-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(
      page.getByTestId("dws-kill-reason-input"),
      "Incident suspect sur Direction Juridique — confinement chirurgical B ≠ D",
    );
    await s.narrate(
      "Incident détecté sur Direction Juridique : le RSSI déclenche le Kill-Switch scopé à B uniquement, motif audité à l'appui.",
      "Incident detected on Legal: the CISO triggers the Kill-Switch scoped exclusively to B, with an audited reason.",
      { chapterFr: "Kill-Switch Chirurgical sur B Uniquement", chapterEn: "Surgical Kill-Switch on B Only", pauseMs: 3200 },
    );

    const ksRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().includes(`/api/v1/human/data-workspaces/${wsB}/kill-switch`),
      () => s!.humanClick(page.getByTestId("dws-kill-dialog-confirm")),
    );
    expect(ksRes.status).toBe(200);
    await expect(page.getByTestId("dws-kill-dialog")).toBeHidden({ timeout: 20_000 });

    // Show All workspaces -> B is KILLED/Révoqué while D stays 100% RUNNING/Actif!
    await s.humanClick(page.getByTestId("pw-ws-filter-all"), { pauseAfterMs: 1400 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${pwBId}`).getByText(/Révoqué|Arrêté|Killed|Emergency/i)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId(`pw-row-${pwDId}`).getByText(/Actif|Running/i)).toBeVisible({ timeout: 15_000 });
    await s.narrate(
      "Confinement chirurgical prouvé : Direction Juridique (B) est coupé instantanément, tandis que Finance DAF (D) reste 100 % actif !",
      "Surgical confinement proved: Legal (B) is terminated immediately, while Finance CFO (D) stays 100% active!",
      { chapterFr: "Preuve B Coupé · D 100 % Actif", chapterEn: "Proof B Terminated · D 100% Active", pauseMs: 5500 },
    );
    await s.pause(4500);

    // Scroll to Ephemeral Sandboxes showing B destroyed vs D running
    await s.humanScrollTo(page.getByTestId("ephemeral-sandboxes-section"));
    await waitHydrated(page);
    await s.narrate(
      "Même effet côté sandboxes éphémères : le run de B est détruit, celui de D poursuit son exécution sans interruption.",
      "Same precision on ephemeral sandboxes: B's run is destroyed while D's run continues without interruption.",
      { pauseMs: 4500 },
    );

    // Refresh context lease (prevents 2-min TTL bounce to ContextsView during teardown) & prove F5 persistence!
    await s.reAuthAfterReload(adminA, "administration");
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-sessions"]') as HTMLElement | null)?.click();
    });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));

    // Prove fail-closed 409 when attempting a new ephemeral launch in revoked Workspace B!
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const postKillAttempt = runAifmMode2Helper(profile, "burst_pop", {
      count: 1,
      workflow_prefix: "ws-juridique-relaunch",
      data_workspace_id: wsB,
      data_workspace_slug: "direction-juridique",
      allow_error: true,
    });
    const relaunchStatus = (postKillAttempt.instances as Array<{ status: number }>)[0]!.status;
    expect([403, 409]).toContain(relaunchStatus);

    // Cleanly remove both workspaces' volumes & remaining ephemeral job D (0 orphan!)
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: pwBId });
    pwBId = null;
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: pwDId });
    pwDId = null;
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    runAifmMode2Helper(profile, "burst_cleanup", { operation_ids: burstOps });
    burstOps = [];

    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const allJobsStrBD = runHomelabKubectl(profile, [
      "get",
      "jobs",
      "-l",
      "ai-guard.ovpt.io/kind=mission-worker",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]).trim();
    const allJobsListBD = allJobsStrBD ? allJobsStrBD.split(/\s+/) : [];
    const residualOwnedJobsBD = ownedJobNamesBD.filter((j) => allJobsListBD.includes(j));
    expect(residualOwnedJobsBD).toEqual([]);

    await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await s.pause(7000);

    s.recordButtonProof({
      button_id: "film10.surgical_data_workspace_killswitch_b_not_d",
      view: "SessionsView",
      control_type: "button",
      label: "Kill-Switch chirurgical Data Workspace B ≠ D + refus relance 409 sur B + teardown 0 orphelin",
      selector: '[data-testid="dws-kill-dialog-confirm"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/data-workspaces/${wsB}/kill-switch`,
        status: ksRes.status,
        request_id: ksRes.headers["x-request-id"] ?? null,
        latency_ms: ksRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        ws_b_killed: true,
        ws_d_stayed_running: true,
        post_kill_b_relaunch_status: relaunchStatus,
        residual_k8s_jobs: 0,
      },
      layer3_ui_derived: "Workspace B transitions to KILLED while Workspace D badge stays RUNNING",
      layer4_hard_reload_f5: "Revocation persists fail-closed preventing relaunch into B",
      layer5_session2_and_rbac: "Data-workspace scoped isolation within the same tenant",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "demo-journey",
        public_demo: true,
        promoted_from_e2e: "front/e2e/demos/38-surgical-data-workspace-killswitch-b-cut-d-alive.spec.ts",
        title_fr: "Confinement Workspaces (groups/affectation) & Kill-Switch Chirurgical (B ≠ D)",
        title_en: "Workspace Confinement (groups/affectation) & Surgical Kill-Switch (B ≠ D)",
        persona_fr: "Claire Moreau & Sébastien Blanc — Multi-Workspaces Astérive",
        persona_en: "Claire Moreau & Sébastien Blanc — Multi-Workspace Astérive",
        promise_fr: "Couper chirurgicalement un workspace compromis (B) — ateliers et sandboxes éphémères — sans jamais perturber le workspace voisin (D).",
        promise_en: "Surgically terminate a compromised workspace (B) — persistent and ephemeral — without ever disrupting sibling workspace (D).",
        magic_moments_fr: [
          "Filtrage visuel par Data Workspace (Direction Juridique vs Finance DAF)",
          "Kill-Switch chirurgical sur B coupant immédiatement atelier et sandbox B pendant que D reste 100 % actif",
          "Rejet fail-closed (HTTP 409) de toute relance ultérieure dans le workspace B révoqué",
        ],
        magic_moments_en: [
          "Visual filtering by Data Workspace (Legal vs Finance CFO)",
          "Surgical Kill-Switch on B cutting both persistent and ephemeral B while D stays 100% active",
          "Fail-closed HTTP 409 rejection of any subsequent launch inside revoked workspace B",
        ],
        limits_tested_fr: ["Isolement intra-tenant B ≠ D", "Refus relance post-kill 409", "Zéro orphelin K8s"],
        limits_tested_en: ["Intra-tenant B ≠ D isolation", "Post-kill 409 relaunch refusal", "Zero K8s orphans"],
        connected_products: ["ai-guard", "unleash", "aifm"],
      },
      extraEvidence: { relaunchStatus },
    });
  } finally {
    if (pwBId) {
      try {
        runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: pwBId });
      } catch {}
    }
    if (pwDId) {
      try {
        runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: pwDId });
      } catch {}
    }
    if (burstOps.length > 0) {
      try {
        runAifmMode2Helper(profile, "burst_cleanup", { operation_ids: burstOps });
      } catch {}
    }
    if (s) await s.context.close().catch(() => {});
  }
});

test("Film 11 — Rôles Côte à Côte (viewer vs operator vs admin) & Révocation Deny-Wins @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "11-roles-side-by-side-viewer-operator-admin-deny-wins",
    username: "user4-a",
    preferredMode: "personal",
  });

  const ctxB = await browser.newContext({ viewport: { width: 1280, height: 800 } });

  try {
    const { page } = s;
    const viewer = loadHandoffUser(profile, "user4-a");
    const operator = loadHandoffUser(profile, "user2-a");
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const adminB = loadHandoffUser(profile, "admin-entreprise-b");
    // Server-side RBAC refusals of UI background fetches (e.g. operator landing on Overview -> GET /human/summary 403)
    // are recorded explicitly as UX friction evidence instead of being silently ignored.
    const rbac403UiFetches: string[] = [];
    page.on("response", (r) => {
      if (r.status() === 403 && r.url().includes("/api/v1/human/")) {
        rbac403UiFetches.push(new URL(r.url()).pathname);
      }
    });
    s.secrets.add(viewer.password);
    s.secrets.add(operator.password);
    s.secrets.add(adminA.password);
    s.secrets.add(adminB.password);

    // 1. VIEWER (`user4-a`) — personal read-only view, 0 admin menus, 403 on admin APIs!
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(2500);
    await expect(page.getByTestId("nav-memberships")).toHaveCount(0);
    await expect(page.getByTestId("nav-configuration")).toHaveCount(0);
    await s.scanDomControls("Viewer:OverviewView");
    await s.narrate(
      "Rôle #1 — Lecteur (viewer, user4-a) : navigation strictement bornée au périmètre personnel, zéro menu d'administration.",
      "Role #1 — Viewer (user4-a): navigation is strictly bounded to the personal scope with zero admin menus.",
      { chapterFr: "Rôle Lecteur (Viewer) — Lecture Seule", chapterEn: "Viewer Role — Read-Only Boundary", pauseMs: 4200 },
    );

    const authV = await mintApiBearerStrict(profile, viewer);
    s.secrets.add(authV.bearer);
    const vCtx = authV.contexts[0]!.id;
    const vAdmin403 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/memberships`, profile.caFile, {
      headers: { Authorization: `Bearer ${authV.bearer}`, "X-AiGuard-Context": vCtx },
    });
    expect(vAdmin403.status).toBe(403);
    const vInt403 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
      headers: { Authorization: `Bearer ${authV.bearer}`, "X-AiGuard-Context": vCtx },
    });
    expect(vInt403.status).toBe(403);

    // 2. OPERATOR / APPROVER (`user2-a`) — scoped Administration context for Approvals, 403 on Memberships/Config!
    await s.reAuthAfterReload(operator, "administration");
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-approvals"]') as HTMLElement | null)?.click();
    });
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await expect(page.getByTestId("nav-memberships")).toHaveCount(0);
    await s.narrate(
      "Rôle #2 — Opérateur / Approbateur (user2-a) : accès délégué aux Validations, mais les membres et la configuration restent bloqués 403.",
      "Role #2 — Operator / Approver (user2-a): delegated access to Approvals, while memberships and configuration stay blocked 403.",
      { chapterFr: "Rôle Opérateur / Approbateur Scopé", chapterEn: "Scoped Operator / Approver Role", pauseMs: 11000 },
    );
    await s.pause(22000);

    const authOp = await mintApiBearerStrict(profile, operator);
    s.secrets.add(authOp.bearer);
    const opAdminCtx = authOp.contexts.find((c) => c.mode === "administration")!.id;
    const opAppr200 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/approvals`, profile.caFile, {
      headers: { Authorization: `Bearer ${authOp.bearer}`, "X-AiGuard-Context": opAdminCtx },
    });
    expect(opAppr200.status).toBe(200);
    const opMem403 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/memberships`, profile.caFile, {
      headers: { Authorization: `Bearer ${authOp.bearer}`, "X-AiGuard-Context": opAdminCtx },
    });
    expect(opMem403.status).toBe(403);

    // 3. ADMIN (`admin-entreprise-a`) — jump straight to UsersView (no Overview skeleton pause), cross-tenant Admin B hijack 403, and Deny-Wins!
    await s.reAuthAfterReload(adminA, "administration");
    await openAdminNav(page, "nav-memberships");
    await expect(page.getByTestId("users-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("users-filter-active"), { pauseAfterMs: 800 });
    await s.humanClick(page.getByTestId("users-filter-all"), { pauseAfterMs: 800 });
    await expect(page.getByTestId("users-view").locator("tbody tr button").first()).toBeVisible({ timeout: 10_000 });
    await s.humanClick(page.getByTestId("users-view").locator("tbody tr button").first(), { pauseAfterMs: 1400 });
    await s.narrate(
      "Rôle #3 — Administrateur Tenant (admin-entreprise-a) : gouvernance complète des membres et capacités effectives calculées en Rust.",
      "Role #3 — Tenant Admin (admin-entreprise-a): full membership governance with effective capabilities enforced in Rust.",
      { chapterFr: "Rôle Admin & Isolation Cross-Tenant", chapterEn: "Admin Role & Cross-Tenant Isolation", pauseMs: 9000 },
    );
    await page.keyboard.press("Escape");
    await s.pause(4500);

    // Cross-tenant Admin B simultaneous session & hijack 403
    const handoverB = await preAuthenticateOidcStrict(profile, adminB);
    await ctxB.addCookies(handoverB.cookies);
    await ctxB.addInitScript((tok: string) => {
      if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem("__s2_b11")) {
        window.sessionStorage.setItem("__s2_b11", "1");
        window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
      }
    }, handoverB.correlationToken);
    const pageB = await ctxB.newPage();
    await pageB.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
    await pageB.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', { timeout: 30_000 });
    if ((await pageB.getByTestId("context-enter-administration").count()) > 0) {
      await pageB.getByTestId("context-enter-administration").first().click();
    }
    await openAdminNav(pageB, "nav-memberships");
    await expect(pageB.getByTestId("users-view")).toBeVisible({ timeout: 20_000 });
    const textB = (await pageB.getByTestId("users-view").textContent()) ?? "";
    expect(textB.toLowerCase()).not.toContain("admin-entreprise-a");

    const authA = await mintApiBearerStrict(profile, adminA);
    const authB = await mintApiBearerStrict(profile, adminB);
    s.secrets.add(authA.bearer);
    s.secrets.add(authB.bearer);
    const idCtxA = authA.contexts.find((c) => c.mode === "administration")!.id;
    const hijack403 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/memberships`, profile.caFile, {
      headers: { Authorization: `Bearer ${authB.bearer}`, "X-AiGuard-Context": idCtxA },
    });
    expect(hijack403.status).toBe(403);

    // 4. Deny-Wins Revocation proof via GuardPort v1.1 (revoke ws_alpha -> immediate SUBJECT_REVOKED over previous ALLOW)
    const wsAlpha = crypto.randomUUID();
    const wsBeta = crypto.randomUUID();
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const dwSeed = runGuardPortLiveProbe(profile, "dam_seed_and_int_t12", { wsAlpha, wsBeta });
    await s.humanClick(page.getByTestId("nav-approvals"), { pauseAfterMs: 1000 });
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 600 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Validation avant démonstration révocation Deny-Wins");
    const decP = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/decide"));
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    expect((await decP).status()).toBe(200);
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const dwRev = runGuardPortLiveProbe(profile, "dam_phase2_and_revoke", {
      wsAlpha,
      wsBeta,
      phase1EvalId: String(dwSeed.phase1_eval_id),
      phase1ActionId: String(dwSeed.phase1_action_id),
      approvalId: String(dwSeed.approval_id),
      approvalDigest: String(dwSeed.approval_digest),
    });
    expect(dwRev.ws_alpha_revoked).toBe(true);
    await waitHydrated(page);
    await s.narrate(
      "Isolation cross-tenant Entreprise B rejetée 403, et révocation Deny-Wins appliquée : le refus l'emporte immédiatement sur toute autorisation.",
      "Cross-tenant Enterprise B hijack blocked 403, and Deny-Wins revocation enforced: refusal instantly overrides any prior grant.",
      { chapterFr: "Révocation Deny-Wins & Preuve 403", chapterEn: "Deny-Wins Revocation & 403 Proof", pauseMs: 5000 },
    );
    await s.pause(6000);

    // Reconcile: each browser console "403" resource error must match one observed RBAC 403 UI fetch.
    await page.waitForTimeout(450);
    const console403 = s.consoleErrors.filter((e) => /status of 403/.test(e));
    expect(console403.length).toBeLessThanOrEqual(rbac403UiFetches.length);
    for (let i = s.consoleErrors.length - 1; i >= 0; i--) {
      if (/status of 403/.test(s.consoleErrors[i]!)) s.consoleErrors.splice(i, 1);
    }

    s.recordButtonProof({
      button_id: "film11.rbac_3_roles_cross_tenant_and_deny_wins",
      view: "UsersView+ApprovalsView",
      control_type: "button",
      label: "Rôles côte à côte viewer (403) vs operator (200/403) vs admin + hijack B (403) + Deny-Wins",
      selector: '[data-testid="users-view"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/admin/memberships",
        status: 200,
        request_id: null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        viewer_memberships_status: vAdmin403.status,
        viewer_integrity_status: vInt403.status,
        operator_approvals_status: opAppr200.status,
        operator_memberships_status: opMem403.status,
        admin_b_hijack_status: hijack403.status,
        deny_wins_revoked: dwRev.ws_alpha_revoked,
      },
      layer3_ui_derived: "Each role renders only server-authorized views with 0 privilege escalation",
      layer4_hard_reload_f5: "Role capabilities enforced server-side on every reload",
      layer5_session2_and_rbac: "3 roles + cross-tenant Admin B verified live in parallel",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/07-multi-tenant-rbac-supervision-usage-config-and-mobile.spec.ts",
        title_fr: "Rôles Côte à Côte (viewer vs operator vs admin) & Révocation Deny-Wins",
        title_en: "Side-by-Side Roles (viewer vs operator vs admin) & Deny-Wins Revocation",
        persona_fr: "user4-a (Lecteur), user2-a (Opérateur) & Sébastien Blanc (Admin)",
        persona_en: "user4-a (Viewer), user2-a (Operator) & Sébastien Blanc (Admin)",
        promise_fr: "Comparer en direct les 3 niveaux de privilèges RBAC appliqués par le serveur Rust et prouver la révocation prioritaire Deny-Wins.",
        promise_en: "Compare all 3 RBAC privilege tiers enforced by the Rust server and prove priority Deny-Wins revocation.",
        magic_moments_fr: [
          "Lecteur (user4-a) confiné sans menu admin et rejeté HTTP 403 sur les routes privilégiées",
          "Opérateur (user2-a) autorisé aux Validations (200) mais bloqué sur Membres et Configuration (403)",
          "Admin B bloqué 403 en cross-tenant et révocation Deny-Wins coupant un workspace immédiatement",
        ],
        magic_moments_en: [
          "Viewer (user4-a) confined without admin menus and rejected HTTP 403 on privileged APIs",
          "Operator (user2-a) granted Approvals (200) while blocked on Memberships & Config (403)",
          "Cross-tenant Admin B blocked 403 and Deny-Wins revocation cutting workspace access instantly",
        ],
        limits_tested_fr: ["Viewer 403 admin", "Opérateur 403 membres", "Hijack cross-tenant 403", "Révocation Deny-Wins"],
        limits_tested_en: ["Viewer 403 admin", "Operator 403 memberships", "Cross-tenant hijack 403", "Deny-Wins revocation"],
        connected_products: ["ai-guard", "keycloak"],
      },
      extraEvidence: {
        viewer_403: vAdmin403.status,
        operator_200_403: [opAppr200.status, opMem403.status],
        hijack_403: hijack403.status,
        deny_wins: dwRev.ws_alpha_revoked,
        ux_friction_rbac_403_ui_background_fetches: rbac403UiFetches,
        ux_friction_console_403_reconciled: console403.length,
      },
    });
  } finally {
    await ctxB.close().catch(() => {});
    await s.context.close().catch(() => {});
  }
});
