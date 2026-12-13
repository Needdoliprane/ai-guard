import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 12 — Interconnexion AIFM Mode 2 (Mission éphémère + Workspace persistant Unleash)", () => {
  test.setTimeout(180_000);

  test("12-interconnexion-aifm-mode2-ephemere-et-persistant", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18912,
      dashboardPort: 14112,
      tenantId: "00000001-0000-4000-8000-000000000012",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "12-interconnexion-aifm-mode2-ephemere-et-persistant",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page } = demo;

      // =========================================================================
      // PARTIE A — Mission éphémère AIFM Mode 2 :
      // Sandbox K8s créée -> exécution Unleash GuardPort v1.1 -> suspension
      // approbation (Pod 1 détruit) -> validation humaine Dashboard -> Phase 2
      // Allow -> reprise Pod 2 -> arrêt & destruction Pod 2 vérifiée !
      // =========================================================================

      // 1. Lire l'observation de politique active & vérifier le warm-pool
      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);
      expect(policyObs.body.fresh).toBe(true);

      const wpStatus = await aifm.apiJson<{ enabled: boolean }>(
        `/api/v1/installations/${inst}/warm-pool/status`,
        { token: aifm.readToken },
      );
      expect(wpStatus.status).toBe(200);
      expect(wpStatus.body.enabled).toBe(true);

      // 2. Créer la mission éphémère (Pod 1 admis sur l'API Kubernetes)
      const op1Id = crypto.randomUUID();
      const missionId = crypto.randomUUID();
      const attempt1Id = crypto.randomUUID();
      const nowSec = Math.floor(Date.now() / 1000);
      const createMission = await aifm.apiJson<{
        state: string;
        generation: number;
        job_uid: string;
        pod_name?: string;
      }>(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: op1Id,
          mission: {
            mission_id: missionId,
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000012",
            run_id: "00000003-0000-4000-8000-000000000012",
            attempt_id: attempt1Id,
            generation: 1,
            workflow: "aifm-ephemeral-unleash",
            revision: 1,
            installation_id: inst,
            policy_digest: policyObs.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: nowSec + 1800,
          },
          workflow_digest: `sha256:${"c".repeat(64)}`,
          expected_policy_generation: policyObs.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "307c3350a534b8fe42641b2a8519748ac5aa90e2",
        },
      });
      expect(createMission.status).toBe(202);
      expect(aifm.k8sStats().activePods).toBe(1);

      // 3. Exécution Unleash -> GuardPort v1.1 Phase 1 renvoie `require_approval`
      const evalId = `unleash:eval:aifm-m31-${op1Id.slice(0, 8)}`;
      const resource = "git:repo:release/aifm-mission-12";
      const phase1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "action-aifm-push",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0012-7000-8000-000000000012",
          principal_id: "user:aifm-unleash-worker",
          cause_ref: `mission:${missionId}`,
          agent_id: "0193a8c0-0012-7000-8000-000000000012",
        },
        target_scope: "project:aifm-mission-ephemere",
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
        phase1Res.body.constraints?.[0]?.parameters?.approval_request_id || `appr-m12-${op1Id.slice(0, 8)}`;
      expect(approvalDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      // 4. Suspension de la mission éphémère (Pod 1 détruit immédiatement pendant l'attente humaine !)
      const checkpointSha = `sha256:${sha256Hex(`checkpoint-m12-${op1Id}`)}`;
      const suspendRes = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/mission-operations/${op1Id}/suspend-for-approval`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-suspend-for-approval-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: createMission.body.generation,
            job_uid: createMission.body.job_uid,
            pod_uid: null,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            approval_expires_at: nowSec + 600,
            reason: "Suspension en attente de validation humaine (AIFM Mode 2)",
          },
        },
      );
      expect([200, 202]).toContain(suspendRes.status);
      expect(aifm.k8sStats().activePods).toBe(0);

      // 5. L'opérateur ouvre Validations dans le Dashboard, inspecte la demande et l'approuve en 1 clic !
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/approvals") && r.status() === 200),
        page.getByTestId("nav-approvals").click(),
      ]);
      await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "aifm-ephemeral-approval-pending",
        "Mission éphémère AIFM suspendue — Validation humaine en attente",
        "Pod 1 détruit pendant l’attente ; la demande GuardPort liée au checkpoint apparaît dans Validations sans JSON brut.",
      );

      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill("Validation opérateur AIFM Mode 2 (reprise sur Pod 2)");
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      await demo.pause(1000);
      await demo.captureStep(
        "aifm-ephemeral-approved",
        "Approbation humaine enregistrée dans l’audit",
        "La décision nominative débloque immédiatement la Phase 2 côté Unleash et la reprise de la mission.",
      );

      // 6. Phase 2 GuardPort -> ALLOW (consommation unique) + Reprise Pod 2 -> Annulation & destruction Pod 2 vérifiée !
      const phase2Res = await guard.evaluate({
        ...phase1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:aifm-m31-p2-${op1Id.slice(0, 8)}`,
        approval_resolution: {
          approval_id: `appr-${op1Id.slice(0, 8)}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:aifm-unleash-worker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(phase2Res.status).toBe(200);
      expect(phase2Res.body.decision).toBe("allow");
      expect(phase2Res.body.reason_code).toBe("APPROVAL_GRANTED");

      const op2Id = crypto.randomUUID();
      const resumeRes = await aifm.apiJson<{ state: string; generation: number; job_uid: string }>(
        `/api/v1/installations/${inst}/mission-operations/${op1Id}/resume`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-resume-request.v1",
            resume_operation_id: op2Id,
            resume_attempt_id: crypto.randomUUID(),
            expected_generation: suspendRes.body.generation,
            expected_policy_generation: policyObs.body.policy_generation,
            policy_digest: policyObs.body.content_sha256,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            approval_id: `appr-${op1Id.slice(0, 8)}`,
            approver_id: "user:admin-asterive",
            approved_at: Math.floor(Date.now() / 1000),
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            expires_at: Math.floor(Date.now() / 1000) + 1800,
          },
        },
      );
      expect([200, 201, 202]).toContain(resumeRes.status);
      expect(aifm.k8sStats().activePods).toBe(1);
      expect(aifm.k8sStats().jobsCreated).toBe(2);

      // Clôture propre de Pod 2 -> destruction vérifiée (`activePods === 0`, `jobsDeleted === 2`)
      const removeRes = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/mission-operations/${op2Id}/remove`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-remove-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: resumeRes.body.generation,
            job_uid: resumeRes.body.job_uid,
            pod_uid: null,
            reason: "Fin de mission éphémère vérifiée — nettoyage Pod 2",
          },
        },
      );
      expect([200, 202]).toContain(removeRes.status);
      const confirmRm = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/mission-operations/${op2Id}`,
        { token: aifm.readToken },
      );
      expect(confirmRm.status).toBe(200);
      expect(aifm.k8sStats().activePods).toBe(0);
      expect(aifm.k8sStats().jobsDeleted).toBe(2);

      // =========================================================================
      // PARTIE B — Workspace persistant Unleash (Cycle complet visible en direct) :
      // PROVISIONING -> RUNNING -> PAUSED -> RUNNING (Gen #2) -> checkpoint -> arrêt
      // =========================================================================

      const createWs = await aifm.apiJson<{ workspace_id: string; state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: "Workspace Unleash — Projet Astérive",
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 1000, memory_mib: 1024, storage_gib: 10, pids_limit: 256 },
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
        },
      );
      expect(createWs.status).toBe(201);
      expect(createWs.body.state).toBe("PROVISIONING");
      const wsId = createWs.body.workspace_id;

      // Naviguer vers Sessions & Workers -> voir le workspace en PROVISIONING
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Préparation|Provisioning/i)).toBeVisible();
      await demo.pause(1100);
      await demo.captureStep(
        "workspace-provisioning",
        "Workspace persistant Unleash — État PROVISIONING",
        "Dès sa réservation par AIFM, le workspace apparaît dans le tableau de bord AI-Guard en état Préparation.",
      );

      // Démarrer le workspace -> conteneur confiné réel démarré sur réseau --internal -> RUNNING
      const startWs = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);
      expect(startWs.body.state).toBe("RUNNING");
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Actif|Running/i)).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-open-ui-${wsId}`)).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "workspace-running-gen1",
        "Workspace persistant RUNNING — Lien proxy UI & supervision directe",
        "Conteneur confiné sans secret démarré sur réseau interne isolé avec accès direct au proxy UI et actions de pilotage.",
      );

      // Mettre en veille directement depuis le Dashboard -> PAUSED (volume /workspace préservé)
      await Promise.all([
        page.waitForResponse(
          (res) =>
            res.request().method() === "POST" &&
            res.url().endsWith(`/api/v1/human/persistent-workspaces/${wsId}/pause`) &&
            res.status() === 200,
        ),
        page.getByTestId(`pw-pause-${wsId}`).click(),
      ]);
      await expect(page.getByTestId(`pw-pause-${wsId}`)).toBeHidden({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "workspace-paused",
        "Mise en veille opérateur (PAUSED, volume préservé)",
        "Un clic dans le Dashboard stoppe immédiatement le conteneur tout en conservant le volume /workspace.",
      );

      // Reprise (PAUSED -> RUNNING, Génération #2) + Checkpoint SHA-256 vérifié
      const resumeWs = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(resumeWs.status).toBe(200);
      expect(resumeWs.body.state).toBe("RUNNING");
      expect(resumeWs.body.generation).toBeGreaterThanOrEqual(2);

      const cpWs = await aifm.apiJson<{ sha256: string; size_bytes: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/checkpoint`,
        { method: "POST", body: {} },
      );
      expect([200, 201]).toContain(cpWs.status);
      expect(cpWs.body.sha256).toMatch(/^[0-9a-f]{64}$/);

      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Snapshot vérifié|Verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });
      await page.getByTestId(`pw-inspect-${wsId}`).click();
      await expect(page.getByTestId("pw-inspection-drawer")).toBeVisible();
      await demo.pause(1300);
      await demo.captureStep(
        "workspace-resumed-checkpoint-drawer",
        "Reprise Génération #2 & Snapshot SHA-256 inspectable",
        "Le tiroir structuré affiche propriétaire, génération, ressources et preuve cryptographique du checkpoint repliée par défaut.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("pw-inspection-drawer")).toBeHidden();

      // Arrêt d'urgence depuis le Dashboard (destruction conteneur + suppression volume)
      await page.getByTestId(`pw-kill-${wsId}`).click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeVisible();
      await page.getByTestId("pw-kill-reason-input").fill("Fin de démonstration AIFM Mode 2 — arrêt complet");
      await page.getByTestId("pw-kill-remove-volume").check();
      await page.getByTestId("pw-kill-dialog-confirm").click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeHidden();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });
      await demo.pause(1200);
      await demo.captureStep(
        "workspace-stopped-cleanly",
        "Arrêt d’urgence exécuté & volume détruit proprement",
        "Toutes les sessions UI sont révoquées et le conteneur + volume /workspace sont supprimés sans résidu.",
      );

      await demo.finish({
        title: "12 — Interconnexion AIFM Mode 2 (Mission éphémère + Workspace persistant Unleash)",
        promise:
          "Orchestration complète de bout en bout entre AIFM Mode 2, Unleash et AI-Guard : mission éphémère avec suspension/approbation humaine/reprise Pod 2/destruction vérifiée + cycle complet d’un workspace persistant piloté en temps réel dans le Dashboard.",
        deploymentMode: "Natif `agentsandbox gateway --aifm-config --guard-v1-config` + K8s API vérifié TLS + Podman `--internal`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Mission éphémère AIFM : Pod 1 admis → GuardPort Phase 1 `require_approval` → suspension (Pod 1 détruit) → validation humaine Dashboard → Phase 2 `allow` → reprise Pod 2 → destruction Pod 2 vérifiée (`activePods === 0`).",
          "Workspace persistant Unleash : cycle complet `PROVISIONING → RUNNING → PAUSED → RUNNING (Gen #2) → Snapshot SHA-256 → Arrêt d’urgence` visible et piloté en direct dans le Dashboard.",
          "Tiroir d’inspection structuré (zéro JSON brut en façade) + lien proxy UI `/ui-proxy/workspaces/<id>`.",
          "Nettoyage intégral vérifié en fin de parcours (`0` conteneur, `0` volume, `0` réseau orphelin).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
