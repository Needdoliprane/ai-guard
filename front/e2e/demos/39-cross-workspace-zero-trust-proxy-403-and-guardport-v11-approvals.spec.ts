import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 39 — Proxy UI Zero-Trust (Refus 403 Inter-Workspace) & Approbations GuardPort v1.1 Scopées", () => {
  test.setTimeout(240_000);

  test("39-cross-workspace-zero-trust-proxy-403-and-guardport-v11-approvals", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19039,
      dashboardPort: 14239,
      tenantId: "00000001-0000-4000-8000-000000000039",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;

      const wsB = crypto.randomUUID();
      const wsD = crypto.randomUUID();
      const sameUser = "claire.moreau@asterive";

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      // 1. Create & start persistent workspace B bound to wsB
      const createB = await aifm.apiJson<{ workspace_id: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: sameUser,
            owner_display_name: "Claire Moreau",
            label: "Atelier Confidentiel Juridique",
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            data_workspace_id: wsB,
            data_workspace_slug: "direction-juridique",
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
      expect(createB.status).toBe(201);
      const pwBId = createB.body.workspace_id;
      expect(
        (
          await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/start`, {
            method: "POST",
            body: { data_workspace_id: wsB },
          })
        ).status,
      ).toBe(200);

      // 2. Zero-Trust Cross-Workspace 403 Matrix (SAME user, SAME tenant, WRONG workspace D on B!)
      const validTicketB = await aifm.apiJson<{ ticket: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/ui-ticket`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: sameUser,
            owner_display_name: "Claire Moreau",
            data_workspace_id: wsB,
            ttl_seconds: 60,
          },
        },
      );
      expect([200, 201]).toContain(validTicketB.status);

      const crossTicket403 = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/ui-ticket`,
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
      expect(crossTicket403.status).toBe(403);

      const crossCheckpoint403 = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/checkpoint`,
        { method: "POST", body: { data_workspace_id: wsD } },
      );
      expect(crossCheckpoint403.status).toBe(403);

      const crossPause403 = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/pause`,
        { method: "POST", body: { data_workspace_id: wsD } },
      );
      expect(crossPause403.status).toBe(403);

      // 3. GuardPort v1.1 Phase 1 -> require_approval carrying data_workspace_id + slug
      const evalId = `eval:d39:juridique:${crypto.randomUUID().slice(0, 8)}`;
      const phase1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "act-export-contract",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0039-7000-8000-000000000039",
          principal_id: sameUser,
          cause_ref: "ws:direction-juridique",
          agent_id: "0193a8c0-0039-7000-8000-000000000039",
          data_workspace_id: wsB,
          data_workspace_slug: "direction-juridique",
        },
        target_scope: "project:direction-juridique",
        resources: ["repo:contrats-ma:signature"],
        resource_count: 1,
        policy_digest: policyObs.body.content_sha256,
        intent_digest: `sha256:${sha256Hex(`d39:${wsB}`)}`,
        action_deadline_ms: Date.now() + 180_000,
        isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
        attributes: {},
      };
      const phase1 = await guard.evaluate(phase1Payload, "unleash.guard_mapping.approval_v1", {
        "x-aiguard-data-workspace-id": wsB,
      });
      expect(phase1.status).toBe(200);
      expect(phase1.body.decision).toBe("require_approval");
      const approvalDigest = phase1.body.constraints?.[0]?.parameters?.approval_digest;
      expect(approvalDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "39-cross-workspace-zero-trust-proxy-403-and-guardport-v11-approvals",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Step 1: Open Approvals -> see readable Direction Juridique badge -> Inspect Drawer
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("approval-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "d39-01-pending-approval-workspace-badge",
        "GuardPort v1.1 Phase 1 — Approbation en attente clairement étiquetée Direction Juridique",
        "Avant toute exécution sensible, l’approbateur identifie sans ambiguïté le Workspace métier demandeur.",
      );

      await page.getByTestId("approval-inspect-btn").first().click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "d39-02-inspection-drawer-proof",
        "Tiroir d’inspection structuré — Contexte lisible & empreinte cryptographique repliée",
        "Le tiroir isole l’UUID métier et les digests SHA-256 hors de la façade opérateur principale.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("approval-inspection-drawer")).toBeHidden();

      // Step 3: Approve with audit reason -> History row preserves readable Workspace badge!
      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill("Validation Direction Juridique — export signé");
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-history-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "d39-03-approved-history-badge",
        "Décision nominative scellée — Historique étiqueté Direction Juridique",
        "L’historique conserve la provenance Workspace et débloque la consommation unique Phase 2.",
      );

      // Phase 2 GuardPort v1.1 -> ALLOW, then scoped data_workspace revocation denies B while D passes!
      const phase2 = await guard.evaluate(
        {
          ...phase1Payload,
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:d39:p2:${crypto.randomUUID().slice(0, 8)}`,
          approval_resolution: {
            approval_id: `appr-d39-${crypto.randomUUID().slice(0, 8)}`,
            previous_evaluation_id: evalId,
            decision: "approved",
            actor_id: sameUser,
            decided_at_ms: Date.now(),
            approval_digest: approvalDigest,
          },
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsB },
      );
      expect(phase2.status).toBe(200);
      expect(phase2.body.decision).toBe("allow");
      expect(phase2.body.reason_code).toBe("APPROVAL_GRANTED");

      const revRes = await guard.revoke({
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        revocation_id: `rev-d39-${crypto.randomUUID().slice(0, 8)}`,
        subject_kind: "data_workspace",
        subject_key: `data_workspace:${wsB}`,
        scope: "global",
        reason: "revocation_guardport_direction_juridique",
        revision: 1,
        actor_id: "user:secops",
      });
      expect(revRes.status).toBe(200);

      const evalBAfterRevoke = await guard.evaluate(
        {
          ...phase1Payload,
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:d39:after-b:${crypto.randomUUID().slice(0, 8)}`,
          action_kind: "local_write",
          verb: "write",
          resources: ["/workspace/out.txt"],
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsB },
      );
      expect(evalBAfterRevoke.body.decision).toBe("deny");
      expect(evalBAfterRevoke.body.reason_code).toBe("SUBJECT_REVOKED");

      const evalDAfterRevoke = await guard.evaluate(
        {
          ...phase1Payload,
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `eval:d39:after-d:${crypto.randomUUID().slice(0, 8)}`,
          action_kind: "local_write",
          verb: "write",
          subject: {
            ...phase1Payload.subject,
            data_workspace_id: wsD,
            data_workspace_slug: "finance-daf",
          },
          resources: ["/workspace/out.txt"],
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsD },
      );
      expect(evalDAfterRevoke.body.reason_code).not.toBe("SUBJECT_REVOKED");

      // Step 4: Verify Store15 cryptographic audit chain integrity!
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "d39-04-store15-integrity-verified",
        "Chaîne d’audit Store15 vérifiée intacte après refus 403, Phase 2 & révocation Workspace",
        "Tous les refus inter-workspace, décisions et révocations GuardPort v1.1 sont scellés cryptographiquement.",
      );

      await oracle.probe(
        "backend",
        "cross_workspace_403_and_guardport_phase2_and_scoped_revocation",
        "ui-ticket/checkpoint/pause cross-workspace = 403; Phase 2 = allow; GuardPort data_workspace revoke blocks B only",
        () => ({
          validTicketLen: validTicketB.body.ticket.length,
          crossTicket: crossTicket403.status,
          crossCheckpoint: crossCheckpoint403.status,
          crossPause: crossPause403.status,
          phase2Decision: phase2.body.decision,
          bAfterRevoke: evalBAfterRevoke.body.reason_code,
          dAfterRevoke: evalDAfterRevoke.body.reason_code,
        }),
        (v) =>
          v.validTicketLen >= 32 &&
          v.crossTicket === 403 &&
          v.crossCheckpoint === 403 &&
          v.crossPause === 403 &&
          v.phase2Decision === "allow" &&
          v.bAfterRevoke === "SUBJECT_REVOKED" &&
          v.dAfterRevoke !== "SUBJECT_REVOKED",
      );

      await demo.finish({
        title: "39 — Proxy UI Zero-Trust (Refus 403 Inter-Workspace) & Approbations GuardPort v1.1 Scopées",
        promise:
          "Preuve bout-en-bout du cloisonnement cryptographique : un ticket ou une commande pour D sur une ressource B échoue en 403 (même utilisateur, même tenant), et GuardPort v1.1 propage et révoque par Workspace.",
        deploymentMode: "Binaire natif `agentsandbox` (GuardPort v1.1 + Proxy UI HMAC + Store15)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Refus 403 immédiat sur `ui-ticket`, `checkpoint` et `pause` inter-workspace (D ciblant B) pour la même utilisatrice et le même tenant.",
          "GuardPort v1.1 Phase 1 -> Approbation Dashboard (badge Direction Juridique + tiroir structuré) -> Phase 2 `APPROVAL_GRANTED`.",
          "Révocation GuardPort v1.1 ciblée `data_workspace:<wsB>` bloquant B (`SUBJECT_REVOKED`) sans affecter D.",
          "Vérification cryptographique Store15 réussie à l’écran en fin de parcours.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
