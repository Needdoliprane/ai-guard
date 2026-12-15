import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 12 — Interconnexion AIFM Mode 2 (Sandboxes Éphémères & Isolation + Workspace persistant Unleash)", () => {
  test.setTimeout(240_000);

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
      const liveRunMarker = `OVPT-GUARD-LIVE-${Date.now().toString(36).toUpperCase()}`;

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "12-interconnexion-aifm-mode2-ephemere-et-persistant",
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

      // =========================================================================
      // PARTIE A — Interface « Sandboxes Éphémères & Preuves d'Isolation » en direct :
      // 1) Mission 1 : Workflow RH SIRH — Traitement pièces CDR
      //    PROVISIONING/RUNNING -> GuardPort Phase 1 -> AWAITING_APPROVAL (Pod 1 détruit)
      //    -> Approbation Dashboard -> Phase 2 Allow -> RESUMING Pod 2 -> DESTROYED (0 pod résiduel)
      // 2) Mission 2 : Workflow automatisé 15 étapes
      //    RUNNING -> InspectionDrawer structuré -> Arrêt d'urgence depuis Dashboard
      //    -> DESTROYED + F5 (0 pod résiduel persisté)
      // =========================================================================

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

      // 1. Créer la mission éphémère #1 : RH SIRH — Traitement pièces CDR (Pod 1 admis)
      const op1Id = crypto.randomUUID();
      const mission1Id = crypto.randomUUID();
      const nowSec = Math.floor(Date.now() / 1000);
      const createMission1 = await aifm.apiJson<{
        state: string;
        generation: number;
        job_uid: string;
      }>(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: op1Id,
          mission: {
            mission_id: mission1Id,
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000012",
            run_id: "00000003-0000-4000-8000-000000000012",
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "aifm-rh-sirh-cdr",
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
      expect(createMission1.status, JSON.stringify(createMission1.body)).toBe(202);
      await oracle.probe(
        "partner",
        "mission RH SIRH : Job + Pod 1 admis côté API Kubernetes (émulateur TLS local)",
        "activePods=1, jobsCreated=1",
        () => aifm.k8sStats(),
        (s) => s.activePods === 1 && s.jobsCreated === 1,
      );

      // Ouvrir Sessions & Workers et afficher la vue live « Sandboxes Éphémères & Preuves d'Isolation »
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(
        page.getByTestId("ephemeral-sandbox-card").filter({ hasText: /RH SIRH/i }).first(),
      ).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-isolation-badges").first()).toContainText(/Egress bloqué/i);
      await expect(page.getByTestId("ephemeral-isolation-badges").first()).toContainText(/Zéro secret/i);
      await demo.pause(1300);
      await demo.captureStep(
        "ephemeral-sirh-live-isolation",
        "Sandboxes Éphémères & Preuves d’Isolation — Workflow RH SIRH actif",
        "La mission éphémère RH SIRH (pièces CDR) apparaît en direct avec ses badges d’isolation (egress bloqué, zéro secret, non-root lecture seule, TTL).",
      );

      // 2. Exécution Unleash -> GuardPort v1.1 Phase 1 renvoie `require_approval`
      const evalId = `unleash:eval:aifm-sirh-${op1Id.slice(0, 8)}`;
      const resource = `sirh:cdr:export:${liveRunMarker}`;
      const phase1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "action-sirh-export",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0012-7000-8000-000000000012",
          principal_id: "user:aifm-unleash-worker",
          cause_ref: `mission:${mission1Id}`,
          agent_id: "0193a8c0-0012-7000-8000-000000000012",
        },
        target_scope: "project:rh-sirh-cdr",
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

      // 3. Suspension de la mission éphémère (Pod 1 détruit immédiatement pendant l'attente humaine !)
      const checkpointSha = `sha256:${sha256Hex(`checkpoint-sirh-${op1Id}`)}`;
      const suspendRes = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/mission-operations/${op1Id}/suspend-for-approval`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-suspend-for-approval-request.v1",
            request_id: crypto.randomUUID(),
            expected_generation: createMission1.body.generation,
            job_uid: createMission1.body.job_uid,
            pod_uid: null,
            approval_request_id: approvalRequestId,
            approval_digest: approvalDigest,
            checkpoint_sha256: checkpointSha,
            checkpoint_generation: 1,
            approval_expires_at: nowSec + 600,
            reason: `Suspension RH SIRH (${liveRunMarker}) en attente de validation humaine`,
          },
        },
      );
      expect([200, 202]).toContain(suspendRes.status);
      await oracle.probe(
        "partner",
        "suspension : Pod 1 détruit côté API Kubernetes (émulateur TLS) et store SUSPENDED_FOR_APPROVAL",
        "activePods=0, state=suspended_for_approval, cleanup_confirmed=1",
        () => ({ pods: aifm.k8sStats().activePods, row: missionRow(op1Id) }),
        (v) => v.pods === 0 && v.row.state === "suspended_for_approval" && v.row.cleanup_confirmed === 1,
      );

      // Rafraîchir la vue Sandboxes Éphémères -> voir AWAITING_APPROVAL + 0 pod résiduel + bouton Valider/Refuser
      await page.getByTestId("ephemeral-sandboxes-refresh-btn").click();
      const sirhAwaiting = page
        .getByTestId("ephemeral-sandbox-card")
        .filter({ hasText: /RH SIRH/i })
        .first();
      await expect(sirhAwaiting).toHaveAttribute("data-sandbox-status", "AWAITING_APPROVAL", {
        timeout: 15_000,
      });
      await expect(page.getByTestId("ephemeral-kpi-residual")).toHaveText("0");
      await demo.pause(1200);
      await demo.captureStep(
        "ephemeral-sirh-awaiting-approval",
        "Sandbox RH SIRH en attente d’approbation (Pod 1 détruit · 0 résidu)",
        "Pendant l’attente humaine, Pod 1 est détruit (0 pod résiduel) et le bouton « Valider / Refuser » mène directement à la validation nominative.",
      );

      // 4. Cliquer sur « Valider / Refuser » dans la carte -> ouvrir Validations -> approuver
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/approvals") && r.status() === 200),
        page.getByTestId("ephemeral-sandbox-approve-btn").first().click(),
      ]);
      await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page
        .getByTestId("approval-reason-input")
        .fill(`Validation opérateur RH SIRH (${liveRunMarker}) — reprise Pod 2`);
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      await demo.pause(1000);
      await demo.captureStep(
        "ephemeral-sirh-approved",
        "Approbation humaine enregistrée dans l’audit",
        "La décision nominative débloque la Phase 2 côté Unleash et autorise la reprise sur Pod 2 neuf.",
      );

      // 5. Phase 2 GuardPort -> ALLOW + Reprise Pod 2 -> Fin de mission & destruction Pod 2 vérifiée !
      const phase2Res = await guard.evaluate({
        ...phase1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:aifm-sirh-p2-${op1Id.slice(0, 8)}`,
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
      await oracle.probe(
        "partner",
        "GuardPort v1.1 : la même approbation rejouée n’accorde aucun second effet",
        "rejeu ≠ allow (consommation unique)",
        async () => {
          const replay = await guard.evaluate({
            ...phase1Payload,
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `unleash:eval:aifm-sirh-replay-${op1Id.slice(0, 8)}`,
            approval_resolution: {
              approval_id: `appr-${op1Id.slice(0, 8)}`,
              previous_evaluation_id: evalId,
              decision: "approved",
              actor_id: "user:aifm-unleash-worker",
              decided_at_ms: Date.now(),
              approval_digest: approvalDigest,
            },
          });
          return { status: replay.status, decision: replay.body.decision, reason: replay.body.reason_code };
        },
        (v) => v.decision !== "allow",
      );

      const policyObsResume = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObsResume.status).toBe(200);
      expect(policyObsResume.body.fresh).toBe(true);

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
            expected_policy_generation: policyObsResume.body.policy_generation,
            policy_digest: policyObsResume.body.content_sha256,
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
      await oracle.probe(
        "partner",
        "reprise : Pod 2 neuf admis (2 Jobs créés au total), mission 1 liée à la reprise",
        "activePods=1, jobsCreated=2, resume_operation_id renseigné",
        () => ({ stats: aifm.k8sStats(), row: missionRow(op1Id) }),
        (v) => v.stats.activePods === 1 && v.stats.jobsCreated === 2 && v.row.resume_operation_id === op2Id,
      );

      // Retour sur Sessions -> voir Pod 2 en RESUMING (étape 4/6 fluide avec barre de progression), puis clôturer proprement
      await page.getByTestId("nav-sessions").click();
      const resumingCard = page
        .locator('[data-testid="ephemeral-sandbox-card"][data-sandbox-status="RESUMING"]')
        .first();
      await expect(resumingCard).toBeVisible({ timeout: 15_000 });
      await expect(resumingCard.getByTestId("ephemeral-lifecycle-stepper")).toContainText(/Étape 4 \/ 6/i);
      await demo.pause(1500);
      await demo.captureStep(
        "ephemeral-sirh-resuming-pod2",
        "Reprise Pod 2 neuf (Étape 4 / 6 · progression fluide)",
        "Après approbation humaine, la mission RH SIRH passe visiblement à l’étape 4/6 (Reprise Pod 2) sur un nouveau Pod vierge distinct du Pod 1 détruit.",
      );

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
            reason: `Clôture propre mission RH SIRH (${liveRunMarker})`,
          },
        },
      );
      expect([200, 202]).toContain(removeRes.status);
      const confirmRm = await aifm.apiJson<{ state: string; cleanup_confirmed?: boolean }>(
        `/api/v1/installations/${inst}/mission-operations/${op2Id}`,
        { token: aifm.readToken },
      );
      expect(confirmRm.status).toBe(200);
      await oracle.probe(
        "backend",
        "clôture Pod 2 : absence confirmée en base et côté API Kubernetes",
        "activePods=0, cleanup_confirmed=1",
        () => ({ pods: aifm.k8sStats().activePods, row: missionRow(op2Id) }),
        (v) => v.pods === 0 && v.row.cleanup_confirmed === 1,
      );

      // 6. Mission éphémère #2 : Workflow automatisé 15 étapes -> InspectionDrawer + Arrêt d'urgence depuis le Dashboard !
      const policyObsM2 = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObsM2.status).toBe(200);
      expect(policyObsM2.body.fresh).toBe(true);

      const op3Id = crypto.randomUUID();
      const mission2Id = crypto.randomUUID();
      const createMission2 = await aifm.apiJson<{ state: string; generation: number; job_uid: string }>(
        `/api/v1/installations/${inst}/mission-operations`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: op3Id,
            mission: {
              mission_id: mission2Id,
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000012",
              run_id: "00000005-0000-4000-8000-000000000012",
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow: "aifm-workflow-15-steps",
              revision: 1,
              installation_id: inst,
              policy_digest: policyObsM2.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
            },
            workflow_digest: `sha256:${"d".repeat(64)}`,
            expected_policy_generation: policyObsM2.body.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "307c3350a534b8fe42641b2a8519748ac5aa90e2",
          },
        },
      );
      expect(createMission2.status).toBe(202);
      expect(aifm.k8sStats().activePods).toBe(1);

      await page.getByTestId("ephemeral-sandboxes-refresh-btn").click();
      const wf15Card = page
        .getByTestId("ephemeral-sandbox-card")
        .filter({ hasText: /15 étapes/i })
        .first();
      await expect(wf15Card).toBeVisible({ timeout: 15_000 });

      // Inspecter la preuve d'isolation dans le tiroir structuré (zéro JSON brut en façade)
      await wf15Card.getByTestId("ephemeral-sandbox-inspect-btn").click();
      await expect(page.getByTestId("ephemeral-sandbox-inspection-drawer")).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "ephemeral-15steps-inspection-drawer",
        "Preuve d’isolation détaillée — Workflow 15 étapes",
        "Le tiroir d’inspection affiche la synthèse humaine et garde les identifiants techniques / preuves cryptographiques repliés par défaut.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("ephemeral-sandbox-inspection-drawer")).toBeHidden();

      // Déclencher l'arrêt d'urgence directement depuis la carte Sandboxes Éphémères
      await wf15Card.getByTestId("ephemeral-sandbox-kill-btn").click();
      await expect(page.getByTestId("ephemeral-sandbox-kill-dialog")).toBeVisible();
      await page
        .getByTestId("ephemeral-kill-reason-input")
        .fill(`Arrêt d’urgence opérateur (${liveRunMarker})`);
      await Promise.all([
        page.waitForResponse(
          (r) =>
            r.request().method() === "POST" &&
            r.url().endsWith(`/api/v1/human/ephemeral-sandboxes/${op3Id}/kill`) &&
            r.status() === 200,
        ),
        page.getByTestId("ephemeral-sandbox-kill-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("ephemeral-sandbox-kill-dialog")).toBeHidden();
      await oracle.probe(
        "backend",
        "arrêt d’urgence Dashboard : Job/Pod supprimé, absence confirmée, admission révoquée",
        "activePods=0, cleanup_confirmed=1, admission accepted=false",
        async () => {
          const admission = await aifm.apiJson<{ accepted?: boolean }>(
            `/api/v1/installations/${inst}/missions/${mission2Id}/admission`,
            { token: aifm.readToken },
          );
          return { pods: aifm.k8sStats().activePods, row: missionRow(op3Id), admission: admission.body.accepted ?? null };
        },
        (v) => v.pods === 0 && v.row.cleanup_confirmed === 1 && v.admission !== true,
      );

      // Filtrer sur Détruites + vérifier 0 pod résiduel
      await page.getByTestId("ephemeral-filter-destroyed").click();
      await expect(page.getByTestId("ephemeral-kpi-residual")).toHaveText("0");
      await expect(page.getByTestId("ephemeral-destruction-proof").first()).toContainText(/0 pod résiduel/i);
      await demo.pause(1300);
      await demo.captureStep(
        "ephemeral-destroyed-zero-residual",
        "Destruction vérifiée — 0 pod résiduel sur toute la chaîne",
        "Après l’arrêt d’urgence et la fin du workflow RH SIRH, l’historique confirme 0 pod/conteneur résiduel et la révocation des permis.",
      );
      await page.getByTestId("ephemeral-filter-all").click();

      // =========================================================================
      // PARTIE B — Workspace persistant Unleash en parallèle :
      // PROVISIONING -> RUNNING (double-clic refusé 409) -> PAUSED -> RUNNING Gen #2
      // -> Snapshot SHA-256 -> Isolation Entreprise B 403 -> Arrêt d'urgence -> F5
      // =========================================================================

      const createWs = await aifm.apiJson<{ workspace_id: string; state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: `Workspace Unleash — Astérive (${liveRunMarker})`,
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

      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible({ timeout: 15_000 });

      // Démarrer le workspace -> RUNNING + harcèlement second start sur RUNNING refusé fail-closed (409)
      const startWs = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);
      expect(startWs.body.state).toBe("RUNNING");
      const wsWorkload = `aig-pw-ws-${wsId.replace(/-/g, "").slice(0, 12)}`;
      const wsVolume = `aig-pw-${aifm.tenantId.replace(/-/g, "").slice(0, 8)}-${wsId.replace(/-/g, "").slice(0, 8)}`;
      const wsRow = () =>
        stack.sqliteQuery("aifm", `SELECT state, generation FROM persistent_workspaces WHERE workspace_id='${wsId}'`)[0] ?? {};
      const liveContainer = await oracle.probe(
        "runtime",
        "workspace RUNNING : un seul conteneur Podman réel en cours d’exécution",
        "1 conteneur running sur le réseau interne",
        () => stack.podmanContainers(`name=^${wsWorkload}$`),
        (c) => c.length === 1 && c[0]?.state === "running",
      );
      const duplicateStart = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(duplicateStart.status).toBe(409);
      await oracle.probe(
        "runtime",
        "second start sur RUNNING : conteneur non remplacé",
        `même identifiant ${liveContainer[0]?.id}`,
        () => stack.podmanContainers(`name=^${wsWorkload}$`),
        (c) => c.length === 1 && c[0]?.id === liveContainer[0]?.id,
      );

      // Isolation cross-owner (Entreprise B / bob) refusée 403 sur émission de ticket UI
      const ticketsBefore = Number(
        stack.sqliteQuery("aifm", `SELECT COUNT(*) AS n FROM persistent_workspace_ui_tickets WHERE workspace_id='${wsId}'`)[0]?.n ?? 0,
      );
      const crossOwnerTicket = await aifm.apiJson(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "bob@boreal",
          },
        },
      );
      expect(crossOwnerTicket.status).toBe(403);
      await oracle.probe(
        "backend",
        "refus cross-owner 403 : 0 ticket UI créé en base",
        `${ticketsBefore} ticket(s) avant = après`,
        () => Number(stack.sqliteQuery("aifm", `SELECT COUNT(*) AS n FROM persistent_workspace_ui_tickets WHERE workspace_id='${wsId}'`)[0]?.n ?? -1),
        (n) => n === ticketsBefore,
      );

      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Actif|Running/i)).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-open-ui-${wsId}`)).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "workspace-running-gen1",
        "Workspace persistant Unleash RUNNING & lien proxy UI sécurisé",
        "Conteneur confiné sans secret démarré (second start concurrent refusé 409, accès Entreprise B refusé 403).",
      );

      // Pause depuis le Dashboard -> PAUSED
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
      await oracle.probe(
        "runtime",
        "pause Dashboard : conteneur arrêté, volume conservé, store PAUSED",
        "0 conteneur running, volume présent, state=PAUSED",
        () => ({
          running: stack.podmanContainers(`name=^${wsWorkload}$`).filter((c) => c.state === "running").length,
          volume: stack.podmanVolumeExists(wsVolume),
          state: wsRow().state,
        }),
        (v) => v.running === 0 && v.volume && v.state === "PAUSED",
      );

      // Reprise Gen #2 + 3 checkpoints consécutifs vérifiés SHA-256
      const resumeWs = await aifm.apiJson<{ state: string; generation: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(resumeWs.status).toBe(200);
      expect(resumeWs.body.generation).toBeGreaterThanOrEqual(2);
      for (let i = 0; i < 3; i += 1) {
        const cp = await aifm.apiJson<{ sha256: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/checkpoint`,
          { method: "POST", body: {} },
        );
        expect([200, 201]).toContain(cp.status);
        expect(cp.body.sha256).toMatch(/^[0-9a-f]{64}$/);
      }
      await oracle.probe(
        "backend",
        "3 checkpoints workspace : 3 reçus distincts et audit_seq strictement croissant",
        "3 checkpoint_id distincts, audit_seq croissant, toujours RUNNING",
        () => ({
          rows: stack.sqliteQuery(
            "aifm",
            `SELECT checkpoint_id, audit_seq FROM persistent_workspace_checkpoints WHERE workspace_id='${wsId}' ORDER BY audit_seq ASC`,
          ),
          state: wsRow().state,
        }),
        (v) =>
          v.rows.length === 3 &&
          new Set(v.rows.map((r) => r.checkpoint_id)).size === 3 &&
          v.rows.every((r, i) => i === 0 || Number(r.audit_seq) > Number(v.rows[i - 1]?.audit_seq)) &&
          v.state === "RUNNING",
      );

      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Snapshot vérifié|Verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });

      // Arrêt d'urgence depuis le Dashboard (destruction conteneur + volume)
      await page.getByTestId(`pw-kill-${wsId}`).click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeVisible();
      await page.getByTestId("pw-kill-reason-input").fill(`Fin de démonstration (${liveRunMarker}) — arrêt complet`);
      await page.getByTestId("pw-kill-remove-volume").check();
      await page.getByTestId("pw-kill-dialog-confirm").click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeHidden();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });
      await oracle.probe(
        "runtime",
        "workspace révoqué : 0 conteneur et volume /workspace supprimé",
        "0 conteneur, volume absent, store KILLED",
        () => ({
          containers: stack.podmanContainers(`name=^${wsWorkload}$`).length,
          volume: stack.podmanVolumeExists(wsVolume),
          state: wsRow().state,
        }),
        (v) => v.containers === 0 && !v.volume && v.state === "KILLED",
      );
      await oracle.probe(
        "backend",
        "reconnexion refusée : aucun nouveau ticket d’accès UI après l’arrêt d’urgence",
        "POST ui-ticket du propriétaire → 403 et 0 ticket supplémentaire",
        async () => {
          const before = Number(stack.sqliteQuery("aifm", `SELECT COUNT(*) AS n FROM persistent_workspace_ui_tickets WHERE workspace_id='${wsId}'`)[0]?.n ?? 0);
          const retry = await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`, {
            method: "POST",
            body: { schema_version: "aifm.persistent-workspace.v1", owner_principal_id: "alice@asterive" },
          });
          const after = Number(stack.sqliteQuery("aifm", `SELECT COUNT(*) AS n FROM persistent_workspace_ui_tickets WHERE workspace_id='${wsId}'`)[0]?.n ?? 0);
          return { status: retry.status, added: after - before };
        },
        (v) => v.status === 403 && v.added === 0,
      );
      await demo.pause(1100);
      await demo.captureStep(
        "workspace-stopped-cleanly",
        "Workspace persistant révoqué & volume /workspace détruit",
        "Arrêt d’urgence exécuté avec révocation des sessions UI et suppression complète sans résidu.",
      );

      await demo.finish({
        title: "12 — Interconnexion AIFM Mode 2 (Sandboxes Éphémères & Isolation + Workspace persistant Unleash)",
        promise:
          "Vue temps réel « Sandboxes Éphémères & Preuves d’Isolation » durant l’exécution de workflows AIFM/Unleash (RH SIRH CDR + workflow 15 étapes, cycle complet jusqu’à DESTROYED + 0 pod résiduel) en parallèle d’un workspace persistant Unleash (reprise Gen #2, 3 checkpoints, isolation 403, arrêt d’urgence).",
        deploymentMode:
          "Natif `agentsandbox gateway --aifm-config --guard-v1-config` + émulateur local de l’API Kubernetes en TLS (Jobs/Pods simulés, pas de kubelet) + conteneurs Podman réels `--internal`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          `Preuve anti-mock horodatée : marqueur réel \`${liveRunMarker}\` propagé dans GuardPort v1.1, l’audit d’approbation humaine et l’arrêt d’urgence.`,
          "Vue « Sandboxes Éphémères & Preuves d’Isolation » filmée en direct : Workflow RH SIRH (pièces CDR) `RUNNING → AWAITING_APPROVAL (Pod 1 détruit) → Approbation Dashboard → RESUMING (Pod 2) → DESTROYED (0 pod résiduel)` + Workflow 15 étapes arrêté par arrêt d’urgence Dashboard.",
          "Sondes : store AIFM (`mission_operations`, `persistent_workspaces`, `persistent_workspace_checkpoints`), émulateur API Kubernetes (`activePods`), GuardPort v1.1 (Phase 2 consommée une seule fois, rejeu refusé), Podman réel (conteneur unique, volume supprimé).",
          "Limite honnête : les missions éphémères tournent contre un émulateur local de l’API Kubernetes (aucun Pod réel sur kubelet) ; la qualification sur cluster réel reste celle de K8s DEV/QA. La coupure d’un WebSocket ouvert via le proxy UI n’est pas filmable ici (réseau `--internal` de la VM Podman non routable depuis macOS) : elle est prouvée par `tests/mandate_41_persistent_unleash_ui.rs`, et la vidéo prouve le refus serveur de toute reconnexion (`403`, `0` ticket).",
          "Workspace persistant Unleash en parallèle : double-start refusé (`409`, même conteneur conservé), accès cross-owner Entreprise B refusé (`403`, `0` ticket créé), pause/reprise Gen #2, 3 checkpoints distincts, arrêt d’urgence + suppression volume.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
