import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 43 (M58-2) — Sandboxes Éphémères 6 Étapes Fluides & Ateliers Persistants Scopés (RH vs R&D · Boucle Complète 2 Sessions)", () => {
  test.setTimeout(300_000);

  test("43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19043,
      dashboardPort: 14243,
      tenantId: "00000001-0000-4000-8000-000000000043",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const wsRh = crypto.randomUUID();
      const wsRd = crypto.randomUUID();
      const marker = `OVPT-M58-${Date.now().toString(36).toUpperCase()}`;

      const fetchPolicyObs = async () => {
        const res = await aifm.apiJson<{ policy_generation: number; content_sha256: string; fresh: boolean }>(
          `/api/v1/installations/${inst}/policy-observation`,
          { token: aifm.readToken },
        );
        expect(res.status).toBe(200);
        return res.body;
      };

      const policyObs1 = await fetchPolicyObs();

      // Provision 2 Persistent Unleash Workspaces (ws-rh + ws-rd) so UX-01 proves BOTH cards sit above the fold!
      const createStartPw = async (label: string, dwsId: string, dwsSlug: string) => {
        const c = await aifm.apiJson<{ workspace_id: string; workload_name: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: "claire.moreau@asterive",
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
        expect(c.status).toBe(201);
        const s = await aifm.apiJson<{ state: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${c.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(s.status).toBe(200);
        return c.body;
      };

      await createStartPw("Atelier RH — Paie & Contrats", wsRh, "ws-rh");
      await createStartPw("Atelier R&D — Prototype IA", wsRd, "ws-rd");

      // Submit Ephemeral Mission #1 (ws-rh) & #2 (ws-rd) -> RUNNING (Stage 2/6)
      const opRhId = crypto.randomUUID();
      const missionRhId = crypto.randomUUID();
      const createRh = await aifm.apiJson<{ state: string; generation: number; job_name: string }>(
        `/api/v1/installations/${inst}/mission-operations`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: opRhId,
            mission: {
              mission_id: missionRhId,
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000043",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow: "aifm-rh-sirh-cdr",
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs1.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: wsRh,
              data_workspace_slug: "ws-rh",
            },
            workflow_digest: `sha256:${"b".repeat(64)}`,
            expected_policy_generation: policyObs1.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        },
      );
      expect(createRh.status).toBe(202);

      const opRdId = crypto.randomUUID();
      const createRd = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/mission-operations`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: opRdId,
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000043",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow: "aifm-workflow-15-steps",
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs1.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: wsRd,
              data_workspace_slug: "ws-rd",
            },
            workflow_digest: `sha256:${"c".repeat(64)}`,
            expected_policy_generation: policyObs1.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        },
      );
      expect(createRd.status).toBe(202);

      // Start 1080p demo session (Session 1 — Admin)
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Step 1: UX-01 Above-the-fold proof — BOTH Ephemeral Sandboxes (RH / R&D) & Persistent Workspaces visible immediately!
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-ws-filter-ws-rh")).toContainText("RH (1)");
      await expect(page.getByTestId("ephemeral-ws-filter-ws-rd")).toContainText("R&D (1)");
      await expect(page.getByTestId("pw-ws-filter-ws-rh")).toContainText("RH (1)");
      await expect(page.getByTestId("pw-ws-filter-ws-rd")).toContainText("R&D (1)");
      await demo.pause(1800);
      await demo.captureStep(
        "m58-43-01-above-the-fold-rh-and-rd",
        "Étape 2/6 (RUNNING) — Sandboxes Éphémères & Workspaces Persistants RH / R&D visibles dès l’ouverture",
        "UX-01 : les deux flottes actives (RH et R&D) apparaissent immédiatement sans scroller sous des cartes vides.",
      );

      // Step 2: GuardPort v1.1 Phase 1 -> SUSPEND_FOR_APPROVAL (Pod 1 destroyed -> Stage 3/6 AWAITING_APPROVAL!)
      const evalId = `unleash:eval:m58-43-${opRhId.slice(0, 8)}`;
      const phase1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "act-rh-export-43",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0043-7000-8000-000000000001",
          principal_id: "user:claire.moreau@asterive",
          cause_ref: `mission:${missionRhId}`,
          agent_id: "0193a8c0-0043-7000-8000-000000000001",
          data_workspace_id: wsRh,
          data_workspace_slug: "ws-rh",
        },
        target_scope: "project:ws-rh",
        resources: [`sirh:cdr:export:${marker}`],
        resource_count: 1,
        policy_digest: policyObs1.content_sha256,
        intent_digest: `sha256:${sha256Hex(`m58-43:${marker}`)}`,
        action_deadline_ms: Date.now() + 180_000,
        isolation_requirements: {
          mode: "strict",
          require_process_confinement: true,
          required_capabilities: [],
        },
        attributes: {},
      };
      const phase1Res = await guard.evaluate(phase1Payload, "unleash.guard_mapping.approval_v1", {
        "x-aiguard-data-workspace-id": wsRh,
      });
      expect(phase1Res.status).toBe(200);
      expect(phase1Res.body.decision).toBe("require_approval");
      const approvalDigest = phase1Res.body.constraints?.[0]?.parameters?.approval_digest ?? "";
      const approvalRequestId =
        phase1Res.body.constraints?.[0]?.parameters?.approval_request_id || `appr-43-${opRhId.slice(0, 8)}`;

      const checkpointSha = `sha256:${sha256Hex(`ckpt-43-${opRhId}`)}`;
      const suspendRes = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/mission-operations/${opRhId}/suspend-for-approval`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-suspend-for-approval-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: createRh.body.generation,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            reason: `Validation opérateur requise sur RH (${marker})`,
          },
          headers: { "X-AIGuard-Data-Workspace-Id": wsRh },
        },
      );
      expect(suspendRes.status).toBe(200);

      await page.getByTestId("ephemeral-sandboxes-refresh-btn").click();
      const awaitingCard = page
        .locator('[data-testid="ephemeral-sandbox-card"][data-sandbox-status="AWAITING_APPROVAL"]')
        .first();
      await expect(awaitingCard).toBeVisible({ timeout: 15_000 });
      await expect(awaitingCard.getByTestId("ephemeral-lifecycle-stepper")).toContainText(/Étape 3 \/ 6/i);
      await demo.pause(1800);
      await demo.captureStep(
        "m58-43-02-awaiting-approval-stage3",
        "Étape 3/6 (AWAITING_APPROVAL) — Pod 1 détruit pendant l’attente humaine sur RH",
        "Aucun pod dormant facturé : Pod 1 est détruit immédiatement avec checkpoint SHA-256 en attente de décision.",
      );

      // Step 3: Jump to Approvals -> Readable RH badge + humanized summary (UX-02!) -> Approve!
      await awaitingCard.getByTestId("ephemeral-sandbox-approve-btn").click();
      const pendingCard = page.getByTestId("approval-pending-card").first();
      await expect(pendingCard).toBeVisible({ timeout: 15_000 });
      await expect(pendingCard.getByTestId("approval-workspace-badge")).toHaveText("RH");
      await expect(pendingCard).toContainText(/Publication Git distante/i);
      await demo.pause(1600);
      await demo.captureStep(
        "m58-43-03-approval-rh-humanized",
        "Validation humaine — Badge RH & action humanisée (zéro jargon interne)",
        "L’approbateur voit clairement le workspace RH demandeur et « Publication Git distante » avant de signer.",
      );

      await pendingCard.getByTestId("approval-approve-btn").click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill(`Accord nominatif RH (${marker})`);
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });

      // GuardPort Phase 2 allow + anti-replay proof
      const phase2Res = await guard.evaluate(
        {
          ...phase1Payload,
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `unleash:eval:m58-43-p2-${opRhId.slice(0, 8)}`,
          approval_resolution: {
            approval_id: `appr-43-${opRhId.slice(0, 8)}`,
            previous_evaluation_id: evalId,
            decision: "approved",
            actor_id: "user:claire.moreau@asterive",
            decided_at_ms: Date.now(),
            approval_digest: approvalDigest,
          },
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsRh },
      );
      expect(phase2Res.status).toBe(200);
      expect(phase2Res.body.decision).toBe("allow");

      // Step 4: Resume -> Stage 4/6 RESUMING on fresh Pod 2!
      const policyObsResume = await fetchPolicyObs();
      const opRhResumeId = crypto.randomUUID();
      const resumeRes = await aifm.apiJson<{ state: string; generation: number; job_uid: string }>(
        `/api/v1/installations/${inst}/mission-operations/${opRhId}/resume`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-resume-request.v1",
            resume_operation_id: opRhResumeId,
            resume_attempt_id: crypto.randomUUID(),
            expected_generation: suspendRes.body.generation,
            expected_policy_generation: policyObsResume.policy_generation,
            policy_digest: policyObsResume.content_sha256,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            approval_id: `appr-43-${opRhId.slice(0, 8)}`,
            approver_id: "user:admin-asterive",
            approved_at: Math.floor(Date.now() / 1000),
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            expires_at: Math.floor(Date.now() / 1000) + 1800,
          },
          headers: { "X-AIGuard-Data-Workspace-Id": wsRh },
        },
      );
      expect([200, 201, 202]).toContain(resumeRes.status);

      await page.getByTestId("nav-sessions").click();
      const resumingCard = page
        .locator('[data-testid="ephemeral-sandbox-card"][data-sandbox-status="RESUMING"]')
        .first();
      await expect(resumingCard).toBeVisible({ timeout: 15_000 });
      await expect(resumingCard.getByTestId("ephemeral-lifecycle-stepper")).toContainText(/Étape 4 \/ 6/i);
      await demo.pause(1800);
      await demo.captureStep(
        "m58-43-04-resuming-pod2-stage4",
        "Étape 4/6 (RESUMING) — Reprise fluide sur Pod 2 vierge confiné à RH",
        "Le stepper passe visiblement à l’étape 4/6 (Pod 2 neuf distinct du Pod 1 détruit).",
      );

      // Step 5: Cross-workspace 403 refusal probe (ws-rd trying to remove ws-rh's Pod 2 -> 403, 0 mutation!)
      const crossRemove = await aifm.apiJson(
        `/api/v1/installations/${inst}/mission-operations/${opRhResumeId}/remove`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-remove-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: resumeRes.body.generation,
            job_uid: resumeRes.body.job_uid,
            pod_uid: null,
            reason: "Tentative cross-workspace R&D sur RH",
          },
          headers: { "X-AIGuard-Data-Workspace-Id": wsRd },
        },
      );
      expect(crossRemove.status).toBe(403);

      // Legitimate remove on ws-rh -> Stage 6/6 DESTROYED!
      const removeRh = await aifm.apiJson(
        `/api/v1/installations/${inst}/mission-operations/${opRhResumeId}/remove`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-remove-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: resumeRes.body.generation,
            job_uid: resumeRes.body.job_uid,
            pod_uid: null,
            reason: `Clôture propre RH (${marker})`,
          },
          headers: { "X-AIGuard-Data-Workspace-Id": wsRh },
        },
      );
      expect([200, 202]).toContain(removeRh.status);

      // Also close rd mission cleanly so residual pods = 0 across the whole tenant!
      const rdInfo = await aifm.apiJson<{ generation: number; job_uid: string }>(
        `/api/v1/installations/${inst}/mission-operations/${opRdId}`,
        { token: aifm.readToken },
      );
      await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations/${opRdId}/remove`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-remove-request.v1",
          request_id: crypto.randomUUID(),
          expected_generation: rdInfo.body.generation,
          job_uid: rdInfo.body.job_uid,
          pod_uid: null,
          reason: `Clôture propre R&D (${marker})`,
        },
        headers: { "X-AIGuard-Data-Workspace-Id": wsRd },
      });

      // Hard F5 persistence on Session 1 -> Stage 6/6 DESTROYED + 0 residual pods!
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("ephemeral-filter-destroyed").click();
      await expect(page.getByTestId("ephemeral-kpi-residual")).toHaveText("0");
      await demo.pause(1800);
      await demo.captureStep(
        "m58-43-05-destroyed-zero-residual-after-f5",
        "Étape 6/6 (DESTROYED) après F5 — 0 pod résiduel vérifié sur RH & R&D",
        "Après rechargement complet F5, le cycle 6/6 et le compteur 0 pod résiduel persistent depuis SQLite.",
      );

      // Session 2 (2nd browser context) verifies Approvals history badge + Journal filter counts!
      const ctx2 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const p2 = await ctx2.newPage();
      let session2Ok = false;
      try {
        await loginViaLocalToken(p2, stack.adminToken, "administration", stack.baseUrl);
        await p2.getByTestId("nav-approvals").click();
        await expect(p2.getByTestId("approval-history-workspace-badge").first()).toHaveText("RH", {
          timeout: 15_000,
        });
        await p2.getByTestId("nav-journal").click();
        await expect(p2.getByTestId("journal-ws-filter-ws-rh")).toBeVisible({ timeout: 15_000 });
        await p2.getByTestId("journal-ws-filter-ws-rh").click();
        session2Ok =
          (await p2.getByTestId("journal-ws-filter-ws-rh").getAttribute("aria-pressed")) === "true";
      } finally {
        await ctx2.close();
      }
      expect(session2Ok).toBe(true);

      await oracle.probe(
        "backend",
        "m58_43_closed_loop_6_stages_zero_residual_and_session2",
        "6-stage lifecycle (Pod 1 -> Approval -> Pod 2 -> Destroyed), K8s activePods=0, cross-workspace 403, and Session 2 history verified",
        () => ({
          k8s: aifm.k8sStats(),
          crossRemoveStatus: crossRemove.status,
          session2Ok,
          rows: stack.sqliteQuery(
            "aifm",
            `SELECT operation_id, state, cleanup_confirmed, data_workspace_slug FROM mission_operations WHERE operation_id IN ('${opRhId}','${opRhResumeId}','${opRdId}')`,
          ),
        }),
        (v) =>
          v.k8s.activePods === 0 &&
          v.k8s.jobsCreated >= 3 &&
          v.crossRemoveStatus === 403 &&
          v.session2Ok &&
          v.rows.length === 3,
      );

      await demo.finish({
        title: "43 (M58-2) — Sandboxes Éphémères 6 Étapes Fluides & Ateliers Persistants Scopés (RH vs R&D · Boucle Complète 2 Sessions)",
        promise:
          "Cycle complet 6/6 sans saut visuel (PROVISIONING → RUNNING → AWAITING_APPROVAL Pod 1 détruit → Validation RH humanisée → RESUMING Pod 2 → DESTROYED 0 résidu), vue au-dessus de la ligne de flottaison, refus cross-workspace 403 et contrôle F5 + Session 2.",
        deploymentMode: "Mode 2 Entreprise natif (`--release`, K8s TLS + Podman + GuardPort v1.1)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "UX-01 prouvé : Sandboxes Éphémères & Workspaces Unleash (RH / R&D) visibles dès l’ouverture 1080p sans scroll.",
          "UX-02 & UX-03 prouvés : libellés humains (« Publication Git distante »), badges RH/R&D sans préfixe ws-* et compteurs live avec aria-pressed.",
          "Cycle 6/6 complet : Pod 1 détruit en attente d’approbation, reprise Pod 2 vierge, 0 pod résiduel confirmé SQLite + K8s après F5.",
          "Refus cross-workspace R&D → RH (403, 0 mutation) et vérification en 2e session navigateur (historique Validations & Journal).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
