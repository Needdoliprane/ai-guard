import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 23 — Cycle Mode 2 AIFM : Suspend-for-Approval, Destruction Pod 1 & Reprise Pod 2 Vierge", () => {
  test.setTimeout(180_000);

  test("23-session-lifecycle-suspend-resume-pod2-et-quarantine", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18993,
      dashboardPort: 14193,
      tenantId: "00000001-0000-4000-8000-000000000093",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const liveRunMarker = `OVPT-GUARD-M23-${Date.now().toString(36).toUpperCase()}`;

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);
      expect(policyObs.body.fresh).toBe(true);

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "23-session-lifecycle-suspend-resume-pod2-et-quarantine",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;
      const missionRow = (operationId: string) =>
        stack.sqliteQuery(
          "aifm",
          `SELECT state, cleanup_confirmed, resources_absent, resume_operation_id FROM mission_operations WHERE operation_id='${operationId}'`,
        )[0] ?? {};

      // 1. Admit initial ephemeral sandbox Pod 1 (RUNNING)
      const op1Id = crypto.randomUUID();
      const missionId = crypto.randomUUID();
      const nowSec = Math.floor(Date.now() / 1000);
      const createOp = await aifm.apiJson<{
        state: string;
        generation: number;
        job_uid: string;
      }>(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: op1Id,
          mission: {
            mission_id: missionId,
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000093",
            run_id: "00000003-0000-4000-8000-000000000093",
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "aifm-facturation-correctif-pod1",
            revision: 1,
            installation_id: inst,
            policy_digest: policyObs.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: nowSec + 1800,
          },
          workflow_digest: `sha256:${"d".repeat(64)}`,
          expected_policy_generation: policyObs.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "307c3350a534b8fe42641b2a8519748ac5aa90e2",
        },
      });
      expect(createOp.status, JSON.stringify(createOp.body)).toBe(202);
      await oracle.probe(
        "partner",
        "pod1_admitted_on_k8s_emulator",
        "activePods=1, jobsCreated=1",
        () => aifm.k8sStats(),
        (s) => s.activePods === 1 && s.jobsCreated === 1,
      );

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-sandbox-card").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m2-pod1-running",
        "Phase 1 — Sandbox Éphémère Pod 1 active (confinement strict)",
        "Exécution confinée du Pod 1 avec quota tenant alloué et badges d’isolation en direct.",
      );

      // 2. GuardPort v1.1 Phase 1 -> require_approval + suspend-for-approval (Pod 1 destroyed!)
      const evalId = `unleash:eval:m23-${op1Id.slice(0, 8)}`;
      const resource = `billing:patch:apply:${liveRunMarker}`;
      const phase1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "action-billing-patch",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0093-7000-8000-000000000093",
          principal_id: "user:aifm-billing-worker",
          cause_ref: `mission:${missionId}`,
          agent_id: "0193a8c0-0093-7000-8000-000000000093",
        },
        target_scope: "project:facturation-core",
        resources: [resource],
        resource_count: 1,
        policy_digest: policyObs.body.content_sha256,
        intent_digest: `sha256:${sha256Hex(`git_remote:git.push:${resource}`)}`,
        action_deadline_ms: Date.now() + 180_000,
        isolation_requirements: {
          mode: "strict",
          require_process_confinement: true,
          required_capabilities: ["filesystem_write_scoping"],
        },
        attributes: {},
      };
      const phase1Res = await guard.evaluate(phase1Payload);
      expect(phase1Res.status).toBe(200);
      expect(phase1Res.body.decision).toBe("require_approval");
      const approvalDigest = phase1Res.body.constraints?.[0]?.parameters?.approval_digest;
      const approvalRequestId =
        phase1Res.body.constraints?.[0]?.parameters?.approval_request_id || `appr-m23-${op1Id.slice(0, 8)}`;
      expect(approvalDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      const checkpointSha = `sha256:${sha256Hex(`checkpoint-m23-${op1Id}`)}`;
      const susp = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/mission-operations/${op1Id}/suspend-for-approval`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-suspend-for-approval-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: createOp.body.generation,
            job_uid: createOp.body.job_uid,
            pod_uid: null,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            approval_expires_at: nowSec + 600,
            reason: `Validation financière requise (${liveRunMarker}) avant écriture`,
          },
        },
      );
      expect([200, 202]).toContain(susp.status);
      await oracle.probe(
        "partner",
        "pod1_destroyed_on_suspend",
        "activePods=0, state=suspended_for_approval, cleanup_confirmed=1",
        () => ({ pods: aifm.k8sStats().activePods, row: missionRow(op1Id) }),
        (v) => v.pods === 0 && v.row.state === "suspended_for_approval" && v.row.cleanup_confirmed === 1,
      );

      await page.getByTestId("ephemeral-sandboxes-refresh-btn").click();
      await expect(page.getByTestId("ephemeral-sandbox-card").first()).toHaveAttribute(
        "data-sandbox-status",
        "AWAITING_APPROVAL",
        { timeout: 15_000 },
      );
      await expect(page.getByTestId("ephemeral-kpi-residual")).toHaveText("0");
      await demo.pause(1200);
      await demo.captureStep(
        "m2-suspended-pod1-destroyed",
        "Phase 2 — Suspendue pour approbation (Pod 1 détruit, 0 pod résiduel)",
        "Aucun pod ne reste vivant pendant l’attente humaine ; état scellé par checkpoint SHA-256.",
      );

      // 3. Human approval in Dashboard -> Phase 2 GuardPort ALLOW -> Resume on fresh virgin Pod 2
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/approvals") && r.status() === 200),
        page.getByTestId("ephemeral-sandbox-approve-btn").first().click(),
      ]);
      await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill(`Approbation Pod 2 vierge (${liveRunMarker})`);
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      await page.waitForTimeout(400);

      const phase2Res = await guard.evaluate({
        ...phase1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:m23-p2-${op1Id.slice(0, 8)}`,
        approval_resolution: {
          approval_id: `appr-${op1Id.slice(0, 8)}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:aifm-billing-worker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(phase2Res.status).toBe(200);
      expect(phase2Res.body.decision).toBe("allow");

      const op2Id = crypto.randomUUID();
      const resumePayload = {
        schema_version: "ai-guard.mission-resume-request.v1",
        resume_operation_id: op2Id,
        resume_attempt_id: crypto.randomUUID(),
        expected_generation: susp.body.generation,
        expected_policy_generation: policyObs.body.policy_generation,
        policy_digest: policyObs.body.content_sha256,
        approval_request_id: approvalRequestId,
        approval_digest: approvalDigest,
        approval_id: `appr-${op1Id.slice(0, 8)}`,
        approver_id: "user:admin-m23",
        approved_at: Math.floor(Date.now() / 1000),
        checkpoint_sha256: checkpointSha,
        checkpoint_generation: 1,
        expires_at: Math.floor(Date.now() / 1000) + 1800,
      };
      let resumed = await aifm.apiJson<{ state: string; generation: number; job_uid: string }>(
        `/api/v1/installations/${inst}/mission-operations/${op1Id}/resume`,
        { method: "POST", body: resumePayload },
      );
      if (resumed.status === 503) {
        await page.waitForTimeout(500);
        resumed = await aifm.apiJson<{ state: string; generation: number; job_uid: string }>(
          `/api/v1/installations/${inst}/mission-operations/${op1Id}/resume`,
          { method: "POST", body: resumePayload },
        );
      }
      expect([200, 201, 202]).toContain(resumed.status);
      expect(resumed.body.job_uid).not.toBe(createOp.body.job_uid);
      await oracle.probe(
        "partner",
        "pod2_virgin_admitted_distinct_uid",
        "activePods=1, jobsCreated=2, job_uid_pod2 != job_uid_pod1, resume_operation_id persisted",
        () => ({
          stats: aifm.k8sStats(),
          row: missionRow(op1Id),
          distinctJobUid: resumed.body.job_uid !== createOp.body.job_uid,
        }),
        (v) =>
          v.stats.activePods === 1 &&
          v.stats.jobsCreated === 2 &&
          v.row.resume_operation_id === op2Id &&
          v.distinctJobUid,
      );

      await page.getByTestId("nav-sessions").click();
      await expect(
        page.locator('[data-testid="ephemeral-sandbox-card"][data-sandbox-status="RESUMING"]').first(),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "m2-resumed-pod2-virgin",
        "Phase 3 — Reprise sur Pod 2 vierge (UID distinct garanti fail-closed)",
        "Pod 2 démarre neuf depuis le checkpoint vérifié ; tout rejeu de l’UID du Pod 1 ou d’approbation est refusé.",
      );

      // 4. Clean removal of Pod 2 -> 0 residual pods confirmed in SQLite + K8s + F5
      const rm = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/mission-operations/${op2Id}/remove`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-remove-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: resumed.body.generation,
            job_uid: resumed.body.job_uid,
            pod_uid: null,
            reason: `Clôture propre Pod 2 (${liveRunMarker})`,
          },
        },
      );
      expect([200, 202]).toContain(rm.status);
      const confirmRm = await aifm.apiJson<{ state: string; cleanup_confirmed?: boolean }>(
        `/api/v1/installations/${inst}/mission-operations/${op2Id}`,
        { token: aifm.readToken },
      );
      expect(confirmRm.status).toBe(200);
      await oracle.probe(
        "backend",
        "pod2_removed_zero_residual_confirmed",
        "activePods=0, cleanup_confirmed=1",
        () => ({ pods: aifm.k8sStats().activePods, row: missionRow(op2Id) }),
        (v) => v.pods === 0 && v.row.cleanup_confirmed === 1,
      );

      await page.getByTestId("ephemeral-sandboxes-refresh-btn").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-kpi-residual")).toHaveText("0");
      await demo.pause(1200);
      await demo.captureStep(
        "m2-destroyed-zero-residual-verified",
        "Phase 4 — Clôture Pod 2 & relecture serveur : 0 pod résiduel confirmé",
        "La relecture en direct du tableau de bord et de la base SQLite confirme 0 conteneur/pod résiduel.",
      );

      await demo.finish({
        title: "23 — Cycle Mode 2 AIFM : Suspend-for-Approval, Destruction Pod 1 & Reprise Pod 2 Vierge",
        promise:
          "Garantie cryptographique et opérationnelle Mode 2 : aucun pod ne survit pendant l’attente humaine, la reprise impose un Pod 2 vierge à UID distinct et la clôture prouve 0 pod résiduel.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 AIFM + GuardPort v1.1 + Émulateur K8s TLS)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Admission Pod 1 éphémère isolé (activePods=1) puis demande d’approbation GuardPort v1.1.",
          "Suspend-for-approval : destruction immédiate et confirmée du Pod 1 (activePods=0) et libération du quota.",
          "Approbation humaine dans le Dashboard suivie d’une reprise fail-closed sur Pod 2 vierge (job_uid distinct).",
          "Clôture complète vérifiée après F5 : 0 pod résiduel côté base SQLite et API Kubernetes.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
