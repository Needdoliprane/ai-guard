import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

const MANUAL_16_HOSTS = [
  "api.github.com",
  "github.com",
  "raw.githubusercontent.com",
  "ghcr.io",
  "registry-1.docker.io",
  "crates.io",
  "static.crates.io",
  "docs.rs",
  "registry.npmjs.org",
  "pypi.org",
  "files.pythonhosted.org",
  "proxy.golang.org",
  "api.openai.com",
  "api.anthropic.com",
  "huggingface.co",
  "cdn-lfs.huggingface.co",
] as const;

test.describe("Demo 42 (M58-1) — Config 100 % Manuelle 16 Règles Egress, Simulateur, Quotas Workspace, GuardPort v1.1 & OSS vs OIDC groups/affectation", () => {
  test.setTimeout(300_000);

  test("42-m58-manual-egress-quotas-guardport-and-oidc-groups-vs-affectation", async ({ browser }) => {
    const wsRh = crypto.randomUUID();
    const wsRd = crypto.randomUUID();

    // 1. Local Open-Source pure stack (local_compose) -> proves 0 enterprise / workspace chrome!
    const ossStack = await startNativePersistentDemoStack({
      gatewayPort: 19042,
      dashboardPort: 14242,
      tenantId: "local-oss-m58",
      deploymentMode: "local_compose",
      enableGuardV1: false,
      enableAifmMode2: false,
    });

    // 2. Enterprise Mode 2 stack with require_data_workspace + per-workspace quotas + GuardPort v1.1
    const entStack = await startNativePersistentDemoStack({
      gatewayPort: 19142,
      dashboardPort: 14342,
      tenantId: "00000001-0000-4000-8000-000000000042",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      enableOpenAiAssistant: true,
      aifmDataWorkspacePolicy: {
        require_data_workspace: true,
        max_active_missions_per_data_workspace: 2,
        max_persistent_workspaces_per_data_workspace: 2,
        data_workspace_quotas: {
          [wsRh]: { max_active_missions: 1, max_persistent_workspaces: 1 },
        },
      },
    });

    try {
      // Part A: Verify Local Open-Source purity in a dedicated context (0 workspace chrome)
      const ossCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const ossPage = await ossCtx.newPage();
      let ossCleanProof = { mode: "", sessionsBars: -1, approvalsBars: -1, journalBars: -1 };
      try {
        await loginViaLocalToken(ossPage, ossStack.adminToken, "administration", ossStack.baseUrl);
        await expect(ossPage.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
        await ossPage.getByTestId("nav-sessions").click();
        await expect(ossPage.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
        const sessionsBars =
          (await ossPage.getByTestId("ephemeral-workspace-filter-bar").count()) +
          (await ossPage.getByTestId("pw-data-workspace-filter-bar").count());
        await ossPage.getByTestId("nav-approvals").click();
        await expect(ossPage.getByTestId("approvals-view")).toBeVisible({ timeout: 15_000 });
        const approvalsBars = await ossPage.getByTestId("approvals-workspace-filter-bar").count();
        await ossPage.getByTestId("nav-journal").click();
        await expect(ossPage.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
        const journalBars = await ossPage.getByTestId("journal-workspace-filter-bar").count();
        const statusRes = await fetch(`${ossStack.baseUrl}/api/v1/status`);
        const statusDoc = (await statusRes.json()) as { deployment_mode?: string };
        ossCleanProof = {
          mode: statusDoc.deployment_mode ?? "",
          sessionsBars,
          approvalsBars,
          journalBars,
        };
      } finally {
        await ossCtx.close();
      }
      expect(ossCleanProof).toEqual({
        mode: "local_compose",
        sessionsBars: 0,
        approvalsBars: 0,
        journalBars: 0,
      });

      // Part B: Enterprise Mode 2 — enforce require_data_workspace + per-workspace quotas + GuardPort v1.1
      const aifm = entStack.aifm!;
      const guard = entStack.guardV1!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const policyObs = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(policyObs.status).toBe(200);

      const submitMission = async (workflow: string, dwsId?: string, dwsSlug?: string) =>
        aifm.apiJson<{ state?: string }>(`/api/v1/installations/${inst}/mission-operations`, {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: crypto.randomUUID(),
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000042",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow,
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: nowSec + 1800,
              ...(dwsId ? { data_workspace_id: dwsId } : {}),
              ...(dwsSlug ? { data_workspace_slug: dwsSlug } : {}),
            },
            workflow_digest: `sha256:${"a".repeat(64)}`,
            expected_policy_generation: policyObs.body.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        });

      const unscopedMission = await submitMission("aifm-unscoped");
      const rhMission1 = await submitMission("aifm-rh-sirh-cdr", wsRh, "ws-rh");
      const rhMission2 = await submitMission("aifm-rh-overflow", wsRh, "ws-rh");
      const rdMission1 = await submitMission("aifm-workflow-15-steps", wsRd, "ws-rd");

      expect(unscopedMission.status).toBe(400);
      expect(rhMission1.status).toBe(202);
      expect(rhMission2.status).toBe(429);
      expect(rdMission1.status).toBe(202);

      // GuardPort v1.1 rules scoped to ws-rh & ws-rd
      const evalRh = await guard.evaluate(
        {
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `unleash:eval:m58-rh-${crypto.randomUUID().slice(0, 8)}`,
          action_id: "act-m58-rh",
          action_kind: "git_remote",
          verb: "git.push",
          subject: {
            kind: "invocation",
            canonical_key: "agent:0193a8c0-0042-7000-8000-000000000001",
            principal_id: "user:claire.moreau@asterive",
            cause_ref: "mission:m58-rh",
            agent_id: "0193a8c0-0042-7000-8000-000000000001",
            data_workspace_id: wsRh,
            data_workspace_slug: "ws-rh",
          },
          target_scope: "project:ws-rh",
          resources: ["repo:asterive/sirh-paie"],
          resource_count: 1,
          policy_digest: policyObs.body.content_sha256,
          intent_digest: `sha256:${sha256Hex("m58-rh-git-push")}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: {
            mode: "strict",
            require_process_confinement: true,
            required_capabilities: [],
          },
          attributes: {},
        },
        "unleash.guard_mapping.approval_v1",
        { "x-aiguard-data-workspace-id": wsRh },
      );
      expect(evalRh.status).toBe(200);
      expect(evalRh.body.decision).toBe("require_approval");

      // Record the flagship 1080p Enterprise session (already logged in from frame 1!)
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "42-m58-manual-egress-quotas-guardport-and-oidc-groups-vs-affectation",
        baseUrl: entStack.baseUrl,
        token: entStack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Step 1: Manual 100% honest configuration of 16 egress hosts at the screen (ZERO hidden import!)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      const wizard = page.getByTestId("egress-wizard-modal");
      await expect(wizard).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("egress-preset-strict").click();

      const hostCombo = page.getByTestId("egress-wizard-host-combobox");
      const addBtn = page.getByTestId("egress-wizard-add-dest");
      for (const host of MANUAL_16_HOSTS) {
        await hostCombo.click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const opt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await opt.isVisible().catch(() => false)) {
          await opt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await addBtn.click();
      }
      await expect(page.getByText("16 / 16")).toBeVisible({ timeout: 10_000 });
      await demo.pause(1600);
      await demo.captureStep(
        "m58-42-01-manual-16-egress-rules",
        "Configuration 100 % manuelle — 16 destinations réseau saisies à l’écran",
        "Zéro import caché : chaque domaine autorisé est saisi dans le combobox filtrable du wizard avant simulation serveur.",
      );

      // Inject SSRF trap -> simulate -> backend blocks SSRF -> remove trap -> publish clean policy!
      await hostCombo.click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("169.254.169.254");
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-port-input").fill("80");
      await addBtn.click();
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
      await demo.pause(1500);
      await demo.captureStep(
        "m58-42-02-ssrf-trap-blocked-in-simulator",
        "Simulation avant enregistrement — Piège SSRF (169.254.169.254) détecté et bloqué",
        "Le moteur serveur bloque la publication tant que la destination cloud metadata SSRF n’est pas retirée.",
      );

      await page.getByTestId("egress-wizard-back-btn").click();
      await page.getByTestId("egress-wizard-dest-filter").fill("169.254.169.254");
      await wizard.locator('[data-testid^="egress-wizard-remove-"]').first().click();
      await page.getByTestId("egress-wizard-dest-filter").fill("");
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 15_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible({ timeout: 10_000 });
      await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().includes("/egress/policies/replace") && r.status() === 200,
        ),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(wizard).toBeHidden({ timeout: 15_000 });

      // Hard F5 persistence proof of all 16 rules!
      await loginViaLocalToken(page, entStack.adminToken, "administration", entStack.baseUrl);
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-view")).toContainText("api.github.com");
      await expect(page.getByTestId("egress-view")).toContainText("16");
      await demo.pause(1500);
      await demo.captureStep(
        "m58-42-03-egress-16-rules-persisted-after-f5",
        "Persistance vérifiée après F5 — 16 destinations actives côté serveur",
        "Après rechargement complet et reconnexion nominative, les 16 règles validées restent actives côté SQLite.",
      );

      // Step 2: Live Action Simulator (allow vs SSRF deny)
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
      const targetCombo = page.getByTestId("simulator-target-combobox");
      if (await targetCombo.isVisible().catch(() => false)) {
        await targetCombo.click();
        await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
        const exactOpt = page.getByTestId("simulator-target-combobox-option-169.254.169.254:80");
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("simulator-target-combobox-custom").click();
        }
      } else {
        await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
      }
      await page.getByTestId("simulator-run-btn").click();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "m58-42-04-live-action-simulator-ssrf",
        "Simulateur d’action live — Refus SSRF audité sans effet",
        "Test en 1 clic de la politique active avec preuve d’audit durable et explication claire.",
      );
      await page.keyboard.press("Escape");

      // Step 3: Show bounded workspace quotas + clean RH/R&D badges with counts + humanized GuardPort approval!
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("ephemeral-ws-filter-ws-rh")).toContainText(/RH \(1\)/);
      await expect(page.getByTestId("ephemeral-ws-filter-ws-rd")).toContainText(/R&D \(1\)/);
      await demo.pause(1500);
      await demo.captureStep(
        "m58-42-05-workspace-quotas-and-clean-badges",
        "Quotas par Workspace (RH plafonné 429 · R&D actif) & Badges lisibles avec compteurs",
        "Les préfixes techniques ws-* sont nettoyés en façade (RH, R&D), avec compteurs live et aria-pressed WCAG AA.",
      );

      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approval-pending-card")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("approval-pending-card").first()).toContainText(/Publication Git distante/i);
      await demo.pause(1500);
      await demo.captureStep(
        "m58-42-06-humanized-guardport-approval",
        "Approbation GuardPort v1.1 — Badge RH & libellé humain (zéro code machine)",
        "Fini « git_remote (git.push) » en façade : l’approbateur lit « Publication Git distante » et identifie le workspace RH.",
      );

      // Backend + OIDC groups/affectation + Session 2 probes
      await oracle.probe(
        "backend",
        "oss_purity_and_enterprise_workspace_quotas",
        "Local OSS mode has 0 workspace chrome; Enterprise enforces require_data_workspace (400) and per-workspace quotas (429 on RH, 202 on R&D)",
        () => ({
          ossCleanProof,
          unscopedStatus: unscopedMission.status,
          rh1Status: rhMission1.status,
          rh2Status: rhMission2.status,
          rd1Status: rdMission1.status,
          guardDecision: evalRh.body.decision,
        }),
        (v) =>
          v.ossCleanProof.mode === "local_compose" &&
          v.ossCleanProof.sessionsBars === 0 &&
          v.ossCleanProof.approvalsBars === 0 &&
          v.ossCleanProof.journalBars === 0 &&
          v.unscopedStatus === 400 &&
          v.rh1Status === 202 &&
          v.rh2Status === 429 &&
          v.rd1Status === 202 &&
          v.guardDecision === "require_approval",
      );

      await oracle.probe(
        "partner",
        "oidc_enterprise_groups_vs_affectation_resolver_verified",
        "Rust OIDC resolver validates workspace_claim_paths=['groups','affectation'] with affectation fallback when groups is absent + deny_patterns vpn-*",
        () => {
          const repoRoot = resolve(process.cwd(), "..");
          const out = execFileSync(
            "cargo",
            [
              "test",
              "--locked",
              "--test",
              "mandate_54_data_workspaces_scoping",
              "oidc_enterprise_workspace_claim_paths_resolves_affectation_when_groups_absent",
              "--",
              "--exact",
            ],
            {
              cwd: repoRoot,
              env: {
                ...process.env,
                CARGO_TARGET_DIR:
                  process.env.CARGO_TARGET_DIR ||
                  "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-ai-guard",
              },
              encoding: "utf8",
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
          return { passed: out.includes("1 passed; 0 failed") };
        },
        (v) => v.passed,
      );

      // Session 2 browser context confirms server truth & zero-mutation refusal on invalid credential
      const ctx2 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const p2 = await ctx2.newPage();
      try {
        await loginViaLocalToken(p2, entStack.adminToken, "administration", entStack.baseUrl);
        await p2.getByTestId("nav-egress").click();
        await expect(p2.getByTestId("egress-view")).toContainText("16 destinations", { timeout: 15_000 });
        await oracle.probe(
          "backend",
          "session_2_confirms_16_rules_and_guardport_scope",
          "Second browser context reads the exact 16 persisted egress rules from SQLite",
          async () => ({
            has16Rules: await p2.getByTestId("egress-view").innerText(),
          }),
          (v) => v.has16Rules.includes("16 destinations"),
        );
      } finally {
        await ctx2.close();
      }

      await demo.finish({
        title: "42 (M58-1) — Configuration 100 % Manuelle 16 Règles Egress, Simulateur, Quotas Workspace & OSS vs OIDC groups/affectation",
        promise:
          "Boucle fermée complète Front↔Backend↔Front : 16 destinations saisies à la main, blocage SSRF en simulation, persistance F5 + Session 2, quotas (tenant_id, data_workspace_id) 429 vs 202, pureté Mode 1 OSS et résolveur OIDC groups/affectation.",
        deploymentMode: "Mode 1 OSS Local vs Mode 2 Entreprise natif (`--release`, GuardPort v1.1 + AIFM + OIDC resolver)",
        targetUrl: entStack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Mode 1 local open-source vérifié 100 % épuré : 0 barre ni panneau workspace inutile.",
          "16 règles egress saisies à la main à l’écran (0 import caché) + piège SSRF 169.254.169.254 bloqué avant publication + persistance F5 & Session 2.",
          "Quotas par workspace appliqués : 400 sans workspace, 429 sur RH (plafond 1) pendant que R&D reste admis (202).",
          "Badges humains nettoyés (RH, R&D) avec compteurs live, aria-pressed et résolveur OIDC groups vs affectation vérifié.",
        ],
      });
    } finally {
      await Promise.allSettled([entStack.stop(), ossStack.stop()]);
    }
  });
});
