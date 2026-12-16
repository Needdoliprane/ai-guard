import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  attachPageWatchdog,
  loginViaLocalToken,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";
import { startNativePersistentDemoStack } from "./demos/helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Mandat 54 Live E2E — Data Workspaces Scoping, 4-View Filters/Badges, Cross-Workspace 403 & Surgical Kill-Switch (B vs D)", () => {
  test.setTimeout(210_000);

  test("proves immutable (tenant_id, data_workspace_id) scoping across Mode 2, GuardPort v1.1, UI 4 views, K8s/Podman labels and surgical B-only Kill-Switch", async ({
    browser,
  }, testInfo) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19116,
      dashboardPort: 14316,
      tenantId: "00000001-0000-4000-8000-000000000054",
      enableGuardV1: true,
      enableAifmMode2: true,
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;

      const wsB = crypto.randomUUID();
      const wsD = crypto.randomUUID();
      const slugB = "direction-juridique";
      const slugD = "finance-daf";
      const sameUser = "claire.moreau@asterive";

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);
      expect(policyObs.body.fresh).toBe(true);

      // 1. Provision & start 2 Persistent Unleash Workspaces (B & D) for the SAME user & SAME tenant
      const makePersistentWs = async (label: string, dwsId: string, dwsSlug: string) => {
        const res = await aifm.apiJson<{ workspace_id: string; state: string; workload_name: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: sameUser,
              owner_display_name: "Claire Moreau",
              label,
              image_digest: aifm.imageDigest,
              runtime_kind: "docker",
              resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
              idle_sleep_secs: 1800,
              ttl_secs: 86400,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
              c14_relay_config: {
                relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
                model_profile_id: "claude-sonnet-managed",
                mtls_secret_name: "unleash-worker-mtls",
                guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
                return_url: "https://hector.dev.ovpt.test/workspaces",
                internal_ui_port: 3000,
              },
            },
          },
        );
        expect(res.status, JSON.stringify(res.body)).toBe(201);
        const startRes = await aifm.apiJson<{ state: string; workload_name?: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${res.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(startRes.status).toBe(200);
        expect(startRes.body.state).toBe("RUNNING");
        return res.body;
      };

      const pwB = await makePersistentWs("Atelier Contrats Sensibles", wsB, slugB);
      const pwD = await makePersistentWs("Atelier Clôture Trésorerie", wsD, slugD);

      // Verify REAL Podman container labels & zero-secret env vars for Workspace B
      const bContainerInfo = stack.podmanInspect(pwB.workload_name);
      expect(bContainerInfo).not.toBeNull();
      const bConfig = (bContainerInfo as { Config?: { Labels?: Record<string, string>; Env?: string[] } }).Config;
      expect(bConfig?.Labels?.["ovpt.io/data-workspace-id"]).toBe(wsB);
      expect(bConfig?.Env ?? []).toContain(`AIGUARD_DATA_WORKSPACE_ID=${wsB}`);
      expect(bConfig?.Env ?? []).toContain(`AIGUARD_DATA_WORKSPACE_SLUG=${slugB}`);

      // 2. Submit 2 Ephemeral Runs (B & D) & verify K8s Job manifests carry ovpt.io/data-workspace-id + env vars
      const nowSec = Math.floor(Date.now() / 1000);
      const submitRun = async (workflow: string, dwsId: string, dwsSlug: string) => {
        const opId = crypto.randomUUID();
        const res = await aifm.apiJson<{ state: string; job_name: string }>(
          `/api/v1/installations/${inst}/mission-operations`,
          {
            method: "POST",
            body: {
              schema_version: "ai-guard.mission-operation-request.v1",
              operation_id: opId,
              mission: {
                mission_id: crypto.randomUUID(),
                tenant_id: aifm.tenantId,
                project_id: "00000004-0000-4000-8000-000000000054",
                run_id: crypto.randomUUID(),
                attempt_id: crypto.randomUUID(),
                generation: 1,
                workflow,
                revision: 1,
                installation_id: inst,
                policy_digest: policyObs.body.content_sha256,
                image_digest: aifm.imageDigest,
                expires_at: nowSec + 1800,
                data_workspace_id: dwsId,
                data_workspace_slug: dwsSlug,
              },
              workflow_digest: `sha256:${"a".repeat(64)}`,
              expected_policy_generation: policyObs.body.policy_generation,
              profile: "bootstrap-abc-v1",
              source_commit: "0123456789abcdef0123456789abcdef01234567",
            },
          },
        );
        expect(res.status, JSON.stringify(res.body)).toBe(202);
        return { opId, jobName: res.body.job_name };
      };

      const runB = await submitRun("aifm-rh-sirh-cdr", wsB, slugB);
      const runD = await submitRun("aifm-workflow-15-steps", wsD, slugD);
      expect(aifm.k8sStats().activeJobs).toBe(2);

      const manifests = aifm.k8sJobManifests();
      const jobB = manifests.find((m) => m.name === runB.jobName)?.manifest as {
        metadata?: { labels?: Record<string, string> };
        spec?: { template?: { metadata?: { labels?: Record<string, string> }; spec?: { containers?: Array<{ env?: Array<{ name: string; value?: string }> }> } } };
      };
      expect(jobB?.metadata?.labels?.["ovpt.io/data-workspace-id"]).toBe(wsB);
      expect(jobB?.spec?.template?.metadata?.labels?.["ovpt.io/data-workspace-id"]).toBe(wsB);
      const workerEnvB = jobB?.spec?.template?.spec?.containers?.[0]?.env ?? [];
      expect(workerEnvB).toContainEqual({ name: "AIGUARD_DATA_WORKSPACE_ID", value: wsB });
      expect(workerEnvB).toContainEqual({ name: "AIGUARD_DATA_WORKSPACE_SLUG", value: slugB });

      // 3. Cross-Workspace 403 Refusal (SAME user, SAME tenant, WRONG data_workspace_id!)
      const crossTicket = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwB.workspace_id}/ui-ticket`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: sameUser,
            owner_display_name: "Claire Moreau",
            data_workspace_id: wsD,
            ttl_seconds: 60,
          },
        },
      );
      expect(crossTicket.status).toBe(403);

      const crossCheckpoint = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwB.workspace_id}/checkpoint`,
        { method: "POST", body: { data_workspace_id: wsD } },
      );
      expect(crossCheckpoint.status).toBe(403);

      const crossCancel = await aifm.apiJson(
        `/api/v1/installations/${inst}/mission-operations/${runB.opId}/cancel`,
        {
          method: "POST",
          headers: { "x-aiguard-data-workspace-id": wsD },
          body: {
            schema_version: "ai-guard.mission-cancel-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: 1,
            reason: "cross_workspace_attempt",
          },
        },
      );
      expect(crossCancel.status).toBe(403);

      // 4. Trigger 2 GuardPort v1.1 Phase 1 approvals carrying exact data_workspace_id + slug (B & D)
      const triggerApproval = async (tag: string, hexIdx: string, dwsId: string, dwsSlug: string) => {
        const res = await guard.evaluate(
          {
            schema_version: "unleash.guard.v1.1",
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `eval:m54:${tag}:${crypto.randomUUID().slice(0, 8)}`,
            action_id: `act-${tag}`,
            action_kind: "git_remote",
            verb: "git.push",
            subject: {
              kind: "invocation",
              canonical_key: `agent:0193a8c0-0054-7000-8000-0000000000${hexIdx}`,
              principal_id: sameUser,
              cause_ref: `ws:${dwsSlug}`,
              agent_id: `0193a8c0-0054-7000-8000-0000000000${hexIdx}`,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
            },
            target_scope: `project:${dwsSlug}`,
            resources: [`repo:${dwsSlug}:export`],
            resource_count: 1,
            policy_digest: policyObs.body.content_sha256,
            intent_digest: `sha256:${sha256Hex(`${tag}:${dwsId}`)}`,
            action_deadline_ms: Date.now() + 180_000,
            isolation_requirements: {
              mode: "strict",
              require_process_confinement: true,
              required_capabilities: [],
            },
            attributes: {},
          },
          "unleash.guard_mapping.approval_v1",
          { "x-aiguard-data-workspace-id": dwsId },
        );
        expect(res.status, JSON.stringify(res.body)).toBe(200);
        expect(res.body.decision).toBe("require_approval");
        return res.body;
      };

      await triggerApproval("juridique", "01", wsB, slugB);
      await triggerApproval("finance", "02", wsD, slugD);

      // 5. Dashboard UI verification across ALL 4 Views (zero raw UUIDs on facade!)
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });

      // Assert ZERO raw wsB / wsD UUID leakage on main UI facade
      const mainFacadeText = (await page.locator("main").textContent()) ?? "";
      expect(mainFacadeText).not.toContain(wsB);
      expect(mainFacadeText).not.toContain(wsD);

      // Ephemeral Workspace Filter Bar & Badges
      await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toBeVisible();
      await expect(page.getByTestId("ephemeral-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await expect(page.getByTestId("ephemeral-workspace-badge").filter({ hasText: "Finance DAF" }).first()).toBeVisible();
      await page.getByTestId(`ephemeral-ws-filter-${slugB}`).click();
      await expect(page.getByTestId("ephemeral-sandbox-card")).toHaveCount(1);
      await expect(page.getByTestId("ephemeral-ws-kill-switch-btn")).toBeVisible();
      await page.getByTestId("ephemeral-ws-filter-all").click();
      await expect(page.getByTestId("ephemeral-sandbox-card")).toHaveCount(2);

      // Persistent Workspace Filter Bar & Badges + Inspection Drawer technical proof
      await expect(page.getByTestId("pw-data-workspace-filter-bar")).toBeVisible();
      await expect(page.getByTestId("persistent-workspace-data-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await expect(page.getByTestId("persistent-workspace-data-badge").filter({ hasText: "Finance DAF" }).first()).toBeVisible();
      await page.getByTestId(`pw-inspect-${pwB.workspace_id}`).click();
      await expect(page.getByTestId("pw-inspection-drawer")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("pw-inspection-drawer")).toBeHidden();

      // Approvals View: Workspace filter + Readable Badges + Approve Finance DAF -> History Badge
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("approval-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await expect(page.getByTestId("approval-workspace-badge").filter({ hasText: "Finance DAF" }).first()).toBeVisible();
      await page.getByTestId(`approvals-ws-filter-${slugD}`).click();
      await expect(page.getByTestId("approval-pending-card")).toHaveCount(1);
      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill("Validation clôture Finance DAF");
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-history-workspace-badge").filter({ hasText: "Finance DAF" }).first()).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("approvals-ws-filter-all").click();

      // Journal View: Workspace filter + Readable Badges
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("journal-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("journal-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await page.getByTestId(`journal-ws-filter-${slugB}`).click();
      await expect(page.getByTestId("journal-workspace-badge").first()).toHaveText("Direction Juridique");
      await page.getByTestId("journal-ws-filter-all").click();

      // 6. SURGICAL WORKSPACE KILL-SWITCH FROM UI (Kill B only -> D stays 100% RUNNING!)
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("pw-data-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId(`pw-ws-filter-${slugB}`).click();
      await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`)).toBeVisible();
      await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`)).toHaveCount(0);

      await page.getByTestId("pw-data-workspace-kill-switch-btn").click();
      await expect(page.getByTestId("dws-kill-dialog")).toBeVisible();
      await page.getByTestId("dws-kill-reason-input").fill("Incident sécurité Direction Juridique — confinement chirurgical");
      await Promise.all([
        page.waitForResponse(
          (r) =>
            r.request().method() === "POST" &&
            r.url().includes(`/api/v1/human/data-workspaces/${wsB}/kill-switch`) &&
            r.status() === 200,
        ),
        page.getByTestId("dws-kill-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("dws-kill-dialog")).toBeHidden({ timeout: 15_000 });

      // Reset filter -> B is KILLED while D is still 100% RUNNING!
      await page.getByTestId("pw-ws-filter-all").click();
      await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`).getByText(/Actif|Running/i)).toBeVisible({
        timeout: 15_000,
      });

      // Verify Backend SQLite, Podman runtime, and K8s Jobs!
      const pwRows = stack.sqliteQuery(
        "aifm",
        `SELECT workspace_id, state, data_workspace_id FROM persistent_workspaces ORDER BY workspace_id`,
      );
      const rowB = pwRows.find((r) => r.workspace_id === pwB.workspace_id);
      const rowD = pwRows.find((r) => r.workspace_id === pwD.workspace_id);
      expect(rowB?.state).toBe("KILLED");
      expect(rowD?.state).toBe("RUNNING");
      expect(stack.podmanInspect(pwB.workload_name)).toBeNull();
      expect(stack.podmanInspect(pwD.workload_name)).not.toBeNull();
      expect(aifm.k8sStats().activeJobs).toBe(1);

      // Refresh policy observation before the post-kill probe so slow host/Podman timing never trips 30s policy freshness (503) before the 409 revoked-workspace check
      const freshPolicyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(freshPolicyObs.status).toBe(200);
      expect(freshPolicyObs.body.fresh).toBe(true);

      // Revoked workspace B refuses new runs fail-closed (409)
      const postKillB = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: crypto.randomUUID(),
          mission: {
            mission_id: crypto.randomUUID(),
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000054",
            run_id: crypto.randomUUID(),
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "aifm-rh-sirh-cdr",
            revision: 1,
            installation_id: inst,
            policy_digest: freshPolicyObs.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: nowSec + 1800,
            data_workspace_id: wsB,
            data_workspace_slug: slugB,
          },
          workflow_digest: `sha256:${"b".repeat(64)}`,
          expected_policy_generation: freshPolicyObs.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "0123456789abcdef0123456789abcdef01234567",
        },
      });
      expect(postKillB.status).toBe(409);

      // F5 reload confirms durable persistence of surgical B-killed / D-running split
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`).getByText(/Actif|Running/i)).toBeVisible({
        timeout: 15_000,
      });

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
      await stack.stop();
    }
  });
});
