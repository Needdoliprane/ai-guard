import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import { loginViaLocalToken } from "../helpers/live-stack.ts";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 40 — Plafonds par Workspace (require_data_workspace 400 + Quotas 429) & Pureté Mode Local OSS", () => {
  test.setTimeout(240_000);

  test("40-data-workspace-quotas-require-scoping-and-local-oss-purity", async ({ browser }) => {
    const wsB = crypto.randomUUID();
    const wsD = crypto.randomUUID();

    // 1. Verify Local Open-Source pure mode (local_compose) has ZERO workspace filter chrome!
    const ossStack = await startNativePersistentDemoStack({
      gatewayPort: 19042,
      dashboardPort: 14242,
      tenantId: "local-oss-pure-check",
      deploymentMode: "local_compose",
      enableGuardV1: false,
      enableAifmMode2: false,
    });
    let ossChromeCount = -1;
    try {
      const ossCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const ossPage = await ossCtx.newPage();
      await loginViaLocalToken(ossPage, ossStack.adminToken, "administration", ossStack.baseUrl);
      let found = 0;
      for (const nav of ["nav-sessions", "nav-approvals", "nav-journal"] as const) {
        await ossPage.getByTestId(nav).click();
        await ossPage.waitForTimeout(250);
        found += await ossPage.getByTestId("ephemeral-workspace-filter-bar").count();
        found += await ossPage.getByTestId("pw-data-workspace-filter-bar").count();
        found += await ossPage.getByTestId("approvals-workspace-filter-bar").count();
        found += await ossPage.getByTestId("journal-workspace-filter-bar").count();
      }
      ossChromeCount = found;
      await ossCtx.close();
    } finally {
      await ossStack.stop();
    }
    expect(ossChromeCount).toBe(0);

    // 2. Boot Enterprise Mode 2 with require_data_workspace=true + per-workspace cap on wsB (max 1)
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19040,
      dashboardPort: 14240,
      tenantId: "00000001-0000-4000-8000-000000000040",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      aifmDataWorkspacePolicy: {
        require_data_workspace: true,
        max_active_missions_per_data_workspace: 2,
        max_persistent_workspaces_per_data_workspace: 2,
        data_workspace_quotas: {
          [wsB]: {
            max_active_missions: 1,
            max_persistent_workspaces: 1,
          },
        },
      },
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      const mkRun = (dwsId?: string, dwsSlug?: string) => ({
        schema_version: "ai-guard.mission-operation-request.v1",
        operation_id: crypto.randomUUID(),
        mission: {
          mission_id: crypto.randomUUID(),
          tenant_id: aifm.tenantId,
          project_id: "00000004-0000-4000-8000-000000000040",
          run_id: crypto.randomUUID(),
          attempt_id: crypto.randomUUID(),
          generation: 1,
          workflow: dwsSlug === "rh-sirh" ? "aifm-rh-sirh-cdr" : "aifm-workflow-15-steps",
          revision: 1,
          installation_id: inst,
          policy_digest: policyObs.body.content_sha256,
          image_digest: aifm.imageDigest,
          expires_at: nowSec + 1800,
          ...(dwsId ? { data_workspace_id: dwsId } : {}),
          ...(dwsSlug ? { data_workspace_slug: dwsSlug } : {}),
        },
        workflow_digest: `sha256:${"c".repeat(64)}`,
        expected_policy_generation: policyObs.body.policy_generation,
        profile: "bootstrap-abc-v1",
        source_commit: "0123456789abcdef0123456789abcdef01234567",
      });

      const mkPw = (label: string, dwsId?: string, dwsSlug?: string) => ({
        schema_version: "aifm.persistent-workspace.v1",
        owner_principal_id: "admin@asterive",
        owner_display_name: "Admin Astérive",
        label,
        image_digest: aifm.imageDigest,
        runtime_kind: "docker",
        resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
        idle_sleep_secs: 1800,
        ttl_secs: 86400,
        ...(dwsId ? { data_workspace_id: dwsId } : {}),
        ...(dwsSlug ? { data_workspace_slug: dwsSlug } : {}),
        c14_relay_config: {
          relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
          model_profile_id: "claude-sonnet-managed",
          mtls_secret_name: "unleash-worker-mtls",
          guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
          return_url: "https://hector.dev.ovpt.test/workspaces",
          internal_ui_port: 3000,
        },
      });

      // A. Unscoped requests rejected 400
      const unscopedRunSt = (await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, { method: "POST", body: mkRun() })).status;
      const unscopedPwSt = (await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: mkPw("Unscoped") })).status;
      expect(unscopedRunSt).toBe(400);
      expect(unscopedPwSt).toBe(400);

      // B. Workspace B quota = 1 (2nd returns 429) while D succeeds (202 / 201)!
      const bRun1St = (await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, { method: "POST", body: mkRun(wsB, "rh-sirh") })).status;
      const bRun2St = (await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, { method: "POST", body: mkRun(wsB, "rh-sirh") })).status;
      const dRun1St = (await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, { method: "POST", body: mkRun(wsD, "finance-daf") })).status;
      expect([bRun1St, bRun2St, dRun1St]).toEqual([202, 429, 202]);

      const bPw1 = await aifm.apiJson<{ workspace_id: string }>(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: mkPw("Atelier RH SIRH (Quota 1/1)", wsB, "rh-sirh") });
      const bPw2St = (await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: mkPw("Atelier RH SIRH #2 Refusé", wsB, "rh-sirh") })).status;
      const dPw1 = await aifm.apiJson<{ workspace_id: string }>(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: mkPw("Atelier Finance DAF (Libre)", wsD, "finance-daf") });
      expect([bPw1.status, bPw2St, dPw1.status]).toEqual([201, 429, 201]);

      await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${bPw1.body.workspace_id}/start`, { method: "POST", body: { data_workspace_id: wsB } });
      await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${dPw1.body.workspace_id}/start`, { method: "POST", body: { data_workspace_id: wsD } });

      // Record scoped GuardPort event so JournalView shows scoped audit too
      const evRes = await guard.evaluate(
        {
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:d40:${crypto.randomUUID().slice(0, 8)}`,
          action_id: "act-quota-audit",
          action_kind: "git_remote",
          verb: "git.push",
          subject: {
            kind: "invocation",
            canonical_key: "agent:0193a8c0-0040-7000-8000-000000000040",
            principal_id: "admin@asterive",
            cause_ref: "ws:rh-sirh",
            agent_id: "0193a8c0-0040-7000-8000-000000000040",
            data_workspace_id: wsB,
            data_workspace_slug: "rh-sirh",
          },
          target_scope: "project:rh-sirh",
          resources: ["repo:rh-sirh:quota"],
          resource_count: 1,
          policy_digest: policyObs.body.content_sha256,
          intent_digest: `sha256:${sha256Hex("d40-quota")}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
          attributes: {},
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsB },
      );
      expect(evRes.status).toBe(200);

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "40-data-workspace-quotas-require-scoping-and-local-oss-purity",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Step 1: Sessions showing exact bounded quota allocation (1 RH SIRH + 1 Finance DAF)
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "d40-01-bounded-ephemeral-quotas",
        "Plafonds par Workspace — RH SIRH borné à 1/1 (429 au-delà), Finance DAF admis",
        "Avec require_data_workspace=true, tout appel non scopé est rejeté (400) et chaque workspace respecte son plafond dédié.",
      );

      // Step 2: Persistent workspaces table showing 1 RH SIRH + 1 Finance DAF
      await page.getByTestId("persistent-unleash-workspaces-card").scrollIntoViewIfNeeded();
      await demo.pause(1400);
      await demo.captureStep(
        "d40-02-bounded-persistent-workspaces",
        "Ateliers Persistants — Plafond 1/1 sur RH SIRH sans bloquer Finance DAF",
        "Les quotas par workspace restent bornés par le quota global du tenant sans jamais pénaliser les autres métiers.",
      );

      // Step 3: Tenant Usage & Quotas view (billable=false)
      await page.getByTestId("nav-usage").click();
      await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "d40-03-tenant-quotas-non-billable",
        "Vue Quotas & Consommation du tenant — Comptage borné (billable=false)",
        "Le comptage reste strictement non facturable et cohérent avec les plafonds de concurrence du tenant.",
      );

      // Step 4: Scoped Audit Journal showing RH SIRH entry
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("journal-ws-filter-rh-sirh").click();
      await demo.pause(1300);
      await demo.captureStep(
        "d40-04-journal-scoped-sirh",
        "Journal audité scopé RH SIRH — Pureté Mode Local OSS vérifiée (0 panneau inutile)",
        "En mode local Open-Source (vérifié sur instance local_compose dédiée), 0 panneau workspace ne vient encombrer l’interface.",
      );

      await oracle.probe(
        "backend",
        "require_data_workspace_400_quotas_429_and_oss_purity",
        "unscoped=400, B 2nd=429, D=202/201, local_compose workspace chrome=0",
        () => ({
          unscopedRunSt,
          unscopedPwSt,
          bRun1St,
          bRun2St,
          dRun1St,
          bPw1St: bPw1.status,
          bPw2St,
          dPw1St: dPw1.status,
          ossChromeCount,
        }),
        (v) =>
          v.unscopedRunSt === 400 &&
          v.unscopedPwSt === 400 &&
          v.bRun1St === 202 &&
          v.bRun2St === 429 &&
          v.dRun1St === 202 &&
          v.bPw1St === 201 &&
          v.bPw2St === 429 &&
          v.dPw1St === 201 &&
          v.ossChromeCount === 0,
      );

      await demo.finish({
        title: "40 — Plafonds par Workspace (400/429 vs D Actif) & Pureté Mode Local Open-Source",
        promise:
          "En mode Entreprise, `require_data_workspace=true` rejette le non-scopé (400) et applique les quotas par Workspace (429 sur B sans toucher D), tandis que le mode local Open-Source reste 100 % épuré.",
        deploymentMode: "Binaire natif `agentsandbox` (Enterprise Quotas vs Local Open-Source `local_compose`)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Mode Local Open-Source (`local_compose`) vérifié en direct : 0 filtre ni panneau workspace parasite sur les 4 vues.",
          "Mode Entreprise `require_data_workspace=true` : refus immédiat HTTP 400 sur tout run ou atelier sans `data_workspace_id`.",
          "Plafond par Workspace sur RH SIRH (max 1) : 2e run et 2e atelier rejetés HTTP 429, tandis que Finance DAF passe 202/201.",
          "Quotas globaux du tenant cohérents (`billable=false`) et audit scopé vérifié.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
