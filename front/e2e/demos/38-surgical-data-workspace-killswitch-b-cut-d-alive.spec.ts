import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 38 — Kill-Switch Chirurgical par Workspace Métier (B Coupé Instantanément · D 100 % Actif)", () => {
  test.setTimeout(240_000);

  test("38-surgical-data-workspace-killswitch-b-cut-d-alive", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19038,
      dashboardPort: 14238,
      tenantId: "00000001-0000-4000-8000-000000000038",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const wsB = crypto.randomUUID();
      const wsD = crypto.randomUUID();
      const sameUser = "claire.moreau@asterive";

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      // Provision Workspace B (Direction Juridique) & Workspace D (Finance DAF) for the SAME user & SAME tenant
      const startPw = async (label: string, dwsId: string, dwsSlug: string) => {
        const res = await aifm.apiJson<{ workspace_id: string; workload_name: string }>(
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
        expect(res.status).toBe(201);
        const st = await aifm.apiJson<{ state: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${res.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(st.status).toBe(200);
        return res.body;
      };

      const pwB = await startPw("Atelier B — Contrats M&A", wsB, "direction-juridique");
      const pwD = await startPw("Atelier D — Trésorerie", wsD, "finance-daf");

      const submitRun = async (workflow: string, dwsId: string, dwsSlug: string) => {
        const opId = crypto.randomUUID();
        const res = await aifm.apiJson<{ job_name: string }>(
          `/api/v1/installations/${inst}/mission-operations`,
          {
            method: "POST",
            body: {
              schema_version: "ai-guard.mission-operation-request.v1",
              operation_id: opId,
              mission: {
                mission_id: crypto.randomUUID(),
                tenant_id: aifm.tenantId,
                project_id: "00000004-0000-4000-8000-000000000038",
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
        expect(res.status).toBe(202);
        return opId;
      };

      await submitRun("aifm-rh-sirh-cdr", wsB, "direction-juridique");
      await submitRun("aifm-workflow-15-steps", wsD, "finance-daf");

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "38-surgical-data-workspace-killswitch-b-cut-d-alive",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Step 1: Both B & D active (2/2 running)
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("persistent-unleash-workspaces-card").scrollIntoViewIfNeeded();
      await demo.pause(1500);
      await demo.captureStep(
        "ws38-01-both-active",
        "Avant Kill-Switch — Workspaces B (Direction Juridique) et D (Finance DAF) 100 % actifs",
        "Même utilisatrice (Claire Moreau), même tenant : 2 ateliers Podman actifs et 2 sandboxes éphémères K8s en cours.",
      );

      // Step 2: Select compromised Workspace B -> Open Scoped Kill-Switch Dialog
      await page.getByTestId("pw-ws-filter-direction-juridique").click();
      await expect(page.getByTestId("pw-data-workspace-kill-switch-btn")).toBeVisible();
      await demo.pause(1000);
      await page.getByTestId("pw-data-workspace-kill-switch-btn").click();
      await expect(page.getByTestId("dws-kill-dialog")).toBeVisible();
      await page
        .getByTestId("dws-kill-reason-input")
        .fill("Incident sécurité sur Direction Juridique — confinement chirurgical sans toucher Finance DAF");
      await demo.pause(1400);
      await demo.captureStep(
        "ws38-02-killswitch-dialog-b",
        "Déclenchement du Kill-Switch scopé à Direction Juridique (motif audité)",
        "La modale confirme la révocation simultanée des ateliers, WebSockets/SSE et runs éphémères de B uniquement.",
      );

      // Step 3: Confirm surgical Kill-Switch -> Reset filter to All -> B KILLED while D stays 100% RUNNING!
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
      await page.getByTestId("pw-ws-filter-all").click();
      await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`).getByText(/Actif|Running/i)).toBeVisible({
        timeout: 15_000,
      });
      await page.getByTestId("persistent-unleash-workspaces-card").scrollIntoViewIfNeeded();
      await demo.pause(1500);
      await demo.captureStep(
        "ws38-03-b-killed-d-running",
        "Après Kill-Switch — Direction Juridique RÉVOQUÉ, Finance DAF 100 % ACTIF",
        "Atelier B et run éphémère B détruits immédiatement ; Atelier D et run éphémère D poursuivent sans interruption.",
      );

      // Step 4: Scroll up to Ephemeral Sandboxes showing B DESTROYED (0 pod) vs D RUNNING!
      await page.getByTestId("ephemeral-sandboxes-section").scrollIntoViewIfNeeded();
      await demo.pause(1400);
      await demo.captureStep(
        "ws38-04-ephemeral-b-destroyed-d-active",
        "Preuve Sandboxes Éphémères — Run B détruit (0 pod résiduel), Run D toujours actif",
        "L’isolation (tenant_id, data_workspace_id) s’applique uniformément aux sandboxes éphémères et aux ateliers persistants.",
      );

      // Refresh policy observation (30s freshness window) then prove fail-closed 409 on new run into revoked B!
      const freshPolicy = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(freshPolicy.status).toBe(200);
      const postKillB = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: crypto.randomUUID(),
          mission: {
            mission_id: crypto.randomUUID(),
            tenant_id: aifm.tenantId,
            project_id: "00000004-0000-4000-8000-000000000038",
            run_id: crypto.randomUUID(),
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "aifm-rh-sirh-cdr",
            revision: 1,
            installation_id: inst,
            policy_digest: freshPolicy.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: Math.floor(Date.now() / 1000) + 1800,
            data_workspace_id: wsB,
            data_workspace_slug: "direction-juridique",
          },
          workflow_digest: `sha256:${"b".repeat(64)}`,
          expected_policy_generation: freshPolicy.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "0123456789abcdef0123456789abcdef01234567",
        },
      });
      expect(postKillB.status).toBe(409);

      await oracle.probe(
        "backend",
        "surgical_killswitch_b_dead_d_alive_sqlite_podman_k8s",
        "B KILLED + 0 Podman container + 409 on relaunch; D 100% RUNNING + live Podman container + 1 K8s job",
        () => {
          const rows = stack.sqliteQuery(
            "aifm",
            `SELECT workspace_id, state FROM persistent_workspaces`,
          );
          const stB = rows.find((r) => r.workspace_id === pwB.workspace_id)?.state;
          const stD = rows.find((r) => r.workspace_id === pwD.workspace_id)?.state;
          return {
            stB,
            stD,
            podmanBAlive: stack.podmanInspect(pwB.workload_name) !== null,
            podmanDAlive: stack.podmanInspect(pwD.workload_name) !== null,
            activeK8sJobs: aifm.k8sStats().activeJobs,
            postKillBStatus: postKillB.status,
          };
        },
        (v) =>
          v.stB === "KILLED" &&
          v.stD === "RUNNING" &&
          !v.podmanBAlive &&
          v.podmanDAlive &&
          v.activeK8sJobs === 1 &&
          v.postKillBStatus === 409,
      );

      await demo.finish({
        title: "38 — Kill-Switch Chirurgical par Workspace Métier : Coupure B Instantanée, Workspace D 100 % Actif",
        promise:
          "Face à un workspace B compromis, l’opérateur coupe en 1 clic tous les ateliers, WebSockets et runs de B sans impacter le workspace D du même tenant et du même utilisateur.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 AIFM + Podman + K8s TLS + Mandat 54)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Même utilisatrice et même tenant : B (Direction Juridique) et D (Finance DAF) actifs côte à côte.",
          "Kill-Switch déclenché depuis le Dashboard avec motif d’audit sur Direction Juridique uniquement.",
          "Destruction immédiate du conteneur Podman B et du Job K8s B ; refus fail-closed 409 sur toute relance dans B.",
          "Workspace D (atelier Podman + run K8s) maintenu 100 % actif et vérifié en SQLite, Podman et Kubernetes.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
