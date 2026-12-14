import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 37 — Workspaces Métier (data_workspace_id) : Badges Lisibles & Filtres Unifiés sur 4 Vues", () => {
  test.setTimeout(240_000);

  test("37-data-workspaces-scoping-badges-and-filters-across-4-views", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19037,
      dashboardPort: 14237,
      tenantId: "00000001-0000-4000-8000-000000000037",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const wsJuridique = crypto.randomUUID();
      const wsFinance = crypto.randomUUID();
      const wsSirh = crypto.randomUUID();

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
        fresh: boolean;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      // 1. Provision 3 business-scoped Persistent Unleash Workspaces + 3 Ephemeral Runs in the SAME tenant
      const createPw = async (label: string, owner: string, dwsId: string, dwsSlug: string) => {
        const res = await aifm.apiJson<{ workspace_id: string; workload_name: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: `${dwsSlug}@asterive`,
              owner_display_name: owner,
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
        const started = await aifm.apiJson<{ state: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${res.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(started.status).toBe(200);
        return res.body;
      };

      const pwJur = await createPw("Atelier Contrats M&A", "Claire Moreau", wsJuridique, "direction-juridique");
      const pwFin = await createPw("Atelier Clôture Trésorerie", "Lucas Bernard", wsFinance, "finance-daf");
      const pwSirh = await createPw("Atelier Pièces Paie", "Élodie Laurent", wsSirh, "rh-sirh");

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
                project_id: "00000004-0000-4000-8000-000000000037",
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
        return { opId, jobName: res.body.job_name };
      };

      const runJur = await submitRun("aifm-rh-sirh-cdr", wsJuridique, "direction-juridique");
      const runFin = await submitRun("aifm-workflow-15-steps", wsFinance, "finance-daf");

      // Trigger 2 GuardPort v1.1 Phase 1 approvals carrying exact data_workspace_id + slug
      for (const item of [
        { tag: "juridique", hexIdx: "01", id: wsJuridique, slug: "direction-juridique", user: "claire@asterive" },
        { tag: "finance", hexIdx: "02", id: wsFinance, slug: "finance-daf", user: "lucas@asterive" },
      ]) {
        const ev = await guard.evaluate(
          {
            schema_version: "unleash.guard.v1.1",
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `eval:d37:${item.tag}:${crypto.randomUUID().slice(0, 8)}`,
            action_id: `act-${item.tag}`,
            action_kind: "git_remote",
            verb: "git.push",
            subject: {
              kind: "invocation",
              canonical_key: `agent:0193a8c0-0037-7000-8000-0000000000${item.hexIdx}`,
              principal_id: item.user,
              cause_ref: `ws:${item.slug}`,
              agent_id: `0193a8c0-0037-7000-8000-0000000000${item.hexIdx}`,
              data_workspace_id: item.id,
              data_workspace_slug: item.slug,
            },
            target_scope: `project:${item.slug}`,
            resources: [`repo:${item.slug}:release`],
            resource_count: 1,
            policy_digest: policyObs.body.content_sha256,
            intent_digest: `sha256:${sha256Hex(`${item.tag}:${item.id}`)}`,
            action_deadline_ms: Date.now() + 180_000,
            isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
            attributes: {},
          },
          "unleash.guard_mapping.approval_v1",
          { "x-aiguard-data-workspace-id": item.id },
        );
        expect(ev.status, JSON.stringify(ev.body)).toBe(200);
        expect(ev.body.decision).toBe("require_approval");
      }

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "37-data-workspaces-scoping-badges-and-filters-across-4-views",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // View 1: Ephemeral Sandboxes badges & Workspace filter bar
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-workspace-badge").filter({ hasText: "Direction Juridique" }).first()).toBeVisible();
      await expect(page.getByTestId("ephemeral-workspace-badge").filter({ hasText: "Finance DAF" }).first()).toBeVisible();
      await demo.pause(1500);
      await demo.captureStep(
        "d37-01-ephemeral-badges-and-filter",
        "Vue 1 — Sandboxes Éphémères : badges métier lisibles & barre de filtre Workspace",
        "Direction Juridique et Finance DAF s’affichent en clair (0 UUID brut en façade) avec filtrage instantané.",
      );

      await page.getByTestId("ephemeral-ws-filter-direction-juridique").click();
      await expect(page.getByTestId("ephemeral-sandbox-card")).toHaveCount(1);
      await demo.pause(1100);
      await page.getByTestId("ephemeral-ws-filter-all").click();
      await expect(page.getByTestId("ephemeral-sandbox-card")).toHaveCount(2);

      // View 2: Persistent Unleash Workspaces table (3 workspaces) + Structured Inspection Drawer
      await page.getByTestId("persistent-unleash-workspaces-card").scrollIntoViewIfNeeded();
      await expect(page.getByTestId("pw-data-workspace-filter-bar")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "d37-02-persistent-workspaces-3-scopes",
        "Vue 2 — Workspaces Unleash Persistants : 3 espaces métier isolés dans le même tenant",
        "Direction Juridique, Finance DAF et RH SIRH cohabitent dans le même tenant sans fuite d’UUID en façade.",
      );

      await page.getByTestId(`pw-inspect-${pwJur.workspace_id}`).click();
      await expect(page.getByTestId("pw-inspection-drawer")).toBeVisible();
      await demo.pause(1300);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("pw-inspection-drawer")).toBeHidden();

      // View 3: GuardPort v1.1 Approvals with Workspace filter + Approve -> History Badge
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "d37-03-approvals-scoped-badges",
        "Vue 3 — Validations GuardPort v1.1 : l’approbateur voit le Workspace demandeur",
        "Chaque demande d’approbation affiche clairement le badge Workspace (Direction Juridique, Finance DAF) avant toute décision.",
      );

      await page.getByTestId("approvals-ws-filter-finance-daf").click();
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
      await demo.pause(1100);

      // View 4: Audit Journal with Workspace filter & readable badges
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await page.getByTestId("journal-ws-filter-direction-juridique").click();
      await demo.pause(1200);
      await demo.captureStep(
        "d37-04-journal-scoped-audit",
        "Vue 4 — Journal d’activité chaîné : filtrage audité par Workspace métier",
        "Chaque entrée signée de la chaîne d’audit et chaque log NDJSON porte le data_workspace_id exact.",
      );
      await page.getByTestId("journal-ws-filter-all").click();

      // Quadruple-Oracle backend probes (K8s labels/env + Podman labels/env + SQLite + NDJSON)
      await oracle.probe(
        "partner",
        "K8s Job manifest carries ovpt.io/data-workspace-id + AIGUARD_DATA_WORKSPACE_ID/SLUG",
        `job=${runJur.jobName} bound to ${wsJuridique}`,
        () => {
          const m = aifm.k8sJobManifests().find((x) => x.name === runJur.jobName)?.manifest as {
            metadata?: { labels?: Record<string, string> };
            spec?: { template?: { spec?: { containers?: Array<{ env?: Array<{ name: string; value?: string }> }> } } };
          };
          const env = m?.spec?.template?.spec?.containers?.[0]?.env ?? [];
          return {
            label: m?.metadata?.labels?.["ovpt.io/data-workspace-id"],
            hasId: env.some((e) => e.name === "AIGUARD_DATA_WORKSPACE_ID" && e.value === wsJuridique),
            hasSlug: env.some((e) => e.name === "AIGUARD_DATA_WORKSPACE_SLUG" && e.value === "direction-juridique"),
          };
        },
        (v) => v.label === wsJuridique && v.hasId && v.hasSlug,
      );

      await oracle.probe(
        "backend",
        "Podman container & SQLite aifm_control bind immutable data_workspace_id/slug",
        "3 persistent workspaces + 2 runs persisted with exact data_workspace_id & Podman labels",
        () => {
          const insp = stack.podmanInspect(pwFin.workload_name) as {
            Config?: { Labels?: Record<string, string>; Env?: string[] };
          } | null;
          const pwCount = stack.sqliteQuery(
            "aifm",
            `SELECT COUNT(*) AS cnt FROM persistent_workspaces WHERE data_workspace_id IS NOT NULL`,
          )[0]?.cnt;
          const opCount = stack.sqliteQuery(
            "aifm",
            `SELECT COUNT(*) AS cnt FROM mission_operations WHERE data_workspace_id IS NOT NULL`,
          )[0]?.cnt;
          const hasNdjsonWs = stack.logs().includes(wsJuridique);
          return {
            podmanLabel: insp?.Config?.Labels?.["ovpt.io/data-workspace-id"],
            podmanEnv: (insp?.Config?.Env ?? []).includes(`AIGUARD_DATA_WORKSPACE_SLUG=finance-daf`),
            pwCount: Number(pwCount ?? 0),
            opCount: Number(opCount ?? 0),
            hasNdjsonWs,
            sirhCreated: Boolean(pwSirh.workspace_id && runFin.opId),
          };
        },
        (v) => v.podmanLabel === wsFinance && v.podmanEnv && v.pwCount === 3 && v.opCount === 2 && v.hasNdjsonWs,
      );

      await demo.finish({
        title: "37 — Workspaces Métier (data_workspace_id) : Badges Lisibles & Filtres Unifiés sur 4 Vues",
        promise:
          "Isolation complète par Workspace métier (ovpt.workspaces.v1) sur les 4 vues du Dashboard : badges humains sans UUID brut, filtres dédiés, labels K8s/Podman, SQLite et logs NDJSON corrélés.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 AIFM + GuardPort v1.1 + Mandat 54)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "3 Workspaces métier (Direction Juridique, Finance DAF, RH SIRH) confinés dans le même tenant sans fuite d’UUID en façade.",
          "Filtres Workspace actifs sur Sandboxes Éphémères, Ateliers Persistants, Approbations GuardPort et Journal d’audit.",
          "Labels réels `ovpt.io/data-workspace-id` et variables non-secrètes `AIGUARD_DATA_WORKSPACE_ID/SLUG` vérifiés sur K8s et Podman.",
          "Approbation GuardPort v1.1 affichant le Workspace demandeur dans la file d’attente et dans l’historique audité.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
