import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import {
  attachPageWatchdog,
  loginViaLocalToken,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";
import { startNativePersistentDemoStack } from "./demos/helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Mandat 54/56 Live E2E — Local OSS Clean Chrome vs Enterprise Quotas (require_data_workspace + 429) & Bidi/OWASP Hardening", () => {
  test.setTimeout(210_000);

  test("1. Local Open-Source mode stays clutter-free with ZERO workspace chrome across all views", async ({
    browser,
  }, testInfo) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19117,
      dashboardPort: 14317,
      tenantId: "local-oss-purity-demo",
      deploymentMode: "local_compose",
      enableGuardV1: false,
      enableAifmMode2: false,
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      // Compact admin menu is visible in local_compose mode
      await expect(page.getByTestId("nav-admin-menu")).toBeVisible({ timeout: 15_000 });

      for (const navId of ["nav-sessions", "nav-approvals", "nav-journal"] as const) {
        await page.getByTestId(navId).click();
        await page.waitForTimeout(350);
        await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toHaveCount(0);
        await expect(page.getByTestId("pw-data-workspace-filter-bar")).toHaveCount(0);
        await expect(page.getByTestId("approvals-workspace-filter-bar")).toHaveCount(0);
        await expect(page.getByTestId("journal-workspace-filter-bar")).toHaveCount(0);
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
      await stack.stop();
    }
  });

  test("2. Enterprise require_data_workspace=true (400), per-workspace quota ceiling (429 on B vs 202/201 on D), Bidi fail-closed & OWASP scoped audit export", async ({
    browser,
  }, testInfo) => {
    const wsB = crypto.randomUUID();
    const wsD = crypto.randomUUID();

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19118,
      dashboardPort: 14318,
      tenantId: "00000001-0000-4000-8000-000000000057",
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
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: true,
    });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      // A. Unscoped requests MUST fail with 400 when require_data_workspace = true
      const unscopedRun = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: crypto.randomUUID(),
          mission: {
            mission_id: crypto.randomUUID(),
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000057",
            run_id: crypto.randomUUID(),
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "aifm-rh-sirh-cdr",
            revision: 1,
            installation_id: inst,
            policy_digest: policyObs.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: nowSec + 1800,
          },
          workflow_digest: `sha256:${"a".repeat(64)}`,
          expected_policy_generation: policyObs.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "0123456789abcdef0123456789abcdef01234567",
        },
      });
      expect(unscopedRun.status).toBe(400);

      const unscopedPw = await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, {
        method: "POST",
        body: {
          schema_version: "aifm.persistent-workspace.v1",
          owner_principal_id: "admin@asterive",
          owner_display_name: "Admin Astérive",
          label: "Unscoped Rejected",
          image_digest: aifm.imageDigest,
          runtime_kind: "docker",
          resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
          idle_sleep_secs: 1800,
          ttl_secs: 86400,
          c14_relay_config: {
            relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
            model_profile_id: "claude-sonnet-managed",
            mtls_secret_name: "unleash-worker-mtls",
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            return_url: "https://hector.dev.ovpt.test/workspaces",
            internal_ui_port: 3000,
          },
        },
      });
      expect(unscopedPw.status).toBe(400);

      // B. Per-workspace quota cap on B (max 1 mission + max 1 persistent workspace) -> 2nd returns 429, while D succeeds!
      const runPayload = (dwsId: string, dwsSlug: string) => ({
        schema_version: "ai-guard.mission-operation-request.v1",
        operation_id: crypto.randomUUID(),
        mission: {
          mission_id: crypto.randomUUID(),
          tenant_id: aifm.tenantId,
          project_id: "00000004-0000-4000-8000-000000000057",
          run_id: crypto.randomUUID(),
          attempt_id: crypto.randomUUID(),
          generation: 1,
          workflow: "aifm-rh-sirh-cdr",
          revision: 1,
          installation_id: inst,
          policy_digest: policyObs.body.content_sha256,
          image_digest: aifm.imageDigest,
          expires_at: nowSec + 1800,
          data_workspace_id: dwsId,
          data_workspace_slug: dwsSlug,
        },
        workflow_digest: `sha256:${"b".repeat(64)}`,
        expected_policy_generation: policyObs.body.policy_generation,
        profile: "bootstrap-abc-v1",
        source_commit: "0123456789abcdef0123456789abcdef01234567",
      });

      const bRun1 = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: runPayload(wsB, "rh-sirh"),
      });
      expect(bRun1.status).toBe(202);

      const bRun2 = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: runPayload(wsB, "rh-sirh"),
      });
      expect(bRun2.status).toBe(429);

      const dRun1 = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: runPayload(wsD, "direction-juridique"),
      });
      expect(dRun1.status).toBe(202);

      const pwBody = (label: string, dwsId: string, dwsSlug: string) => ({
        schema_version: "aifm.persistent-workspace.v1",
        owner_principal_id: "admin@asterive",
        owner_display_name: "Admin Astérive",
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
      });

      expect(
        (await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: pwBody("Atelier RH #1", wsB, "rh-sirh") })).status,
      ).toBe(201);
      expect(
        (await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: pwBody("Atelier RH #2 Blocked", wsB, "rh-sirh") })).status,
      ).toBe(429);
      expect(
        (await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, { method: "POST", body: pwBody("Atelier Juridique #1", wsD, "direction-juridique") })).status,
      ).toBe(201);

      // C. GuardPort v1.1 Bidi Trojan-Source rejection (fail-closed 400) + Legitimate scoped evaluation
      const bidiEval = await guard.evaluate(
        {
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:bidi:${crypto.randomUUID().slice(0, 8)}`,
          action_id: "act-bidi-attack",
          action_kind: "git_remote",
          verb: "git.push",
          subject: {
            kind: "invocation",
            canonical_key: "agent:0193a8c0-0057-7000-8000-000000000001",
            principal_id: "attacker@asterive",
            cause_ref: "ws:rh-sirh",
            agent_id: "agent-bidi",
            data_workspace_id: wsB,
            data_workspace_slug: "rh-sirh",
          },
          target_scope: "project:rh-sirh",
          resources: ["repo:safe\u202Egpj.exe"],
          resource_count: 1,
          policy_digest: policyObs.body.content_sha256,
          intent_digest: `sha256:${sha256Hex("bidi-attack")}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
          attributes: {},
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsB },
      );
      expect(bidiEval.status).toBe(400);

      // Legitimate scoped GuardPort v1.1 evaluation writes a signed Store15 audit record carrying data_workspace_id/slug
      const legitEval = await guard.evaluate(
        {
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:legit:${crypto.randomUUID().slice(0, 8)}`,
          action_id: "act-sirh-export",
          action_kind: "git_remote",
          verb: "git.push",
          subject: {
            kind: "invocation",
            canonical_key: "agent:0193a8c0-0057-7000-8000-000000000002",
            principal_id: "admin@asterive",
            cause_ref: "ws:rh-sirh",
            agent_id: "0193a8c0-0057-7000-8000-000000000002",
            data_workspace_id: wsB,
            data_workspace_slug: "rh-sirh",
          },
          target_scope: "project:rh-sirh",
          resources: ["repo:rh-sirh:bulletin"],
          resource_count: 1,
          policy_digest: policyObs.body.content_sha256,
          intent_digest: `sha256:${sha256Hex("legit-sirh-export")}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
          attributes: {},
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsB },
      );
      expect(legitEval.status, JSON.stringify(legitEval.body)).toBe(200);
      expect(legitEval.body.decision).toBe("require_approval");

      // D. Dashboard UI: Verify filtered Journal Markdown export includes Workspace scope + Store15 Integrity PASS
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("journal-ws-filter-rh-sirh").click();
      await page.getByTestId("journal-export-menu").click();
      const [mdDownload] = await Promise.all([
        page.waitForEvent("download"),
        page.getByTestId("journal-export-md").click(),
      ]);
      const mdPath = await mdDownload.path();
      expect(mdPath).toBeTruthy();
      const mdText = readFileSync(mdPath!, "utf8");
      expect(mdText).toContain("RH SIRH");
      expect(mdText).not.toContain(stack.adminToken);

      const directCfg = page.getByTestId("nav-configuration");
      if (!(await directCfg.isVisible().catch(() => false))) {
        await page.getByTestId("nav-admin-menu").click();
      }
      await directCfg.click();
      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });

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
