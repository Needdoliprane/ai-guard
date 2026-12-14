import { expect, test, type Page } from "@playwright/test";
import crypto from "node:crypto";
import { join } from "node:path";
import {
  DEMO_OUT_ROOT,
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

async function loginViaLoopbackOidc(page: Page, baseUrl: string): Promise<void> {
  await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
  const ssoBtn = page.getByTestId("login-sso-btn");
  await expect(ssoBtn).toBeVisible({ timeout: 20_000 });
  await ssoBtn.click();
  await page.waitForSelector(
    '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 25_000 },
  );
  const adminEnter = page.getByTestId("context-enter-administration").first();
  if (await adminEnter.isVisible().catch(() => false)) {
    await adminEnter.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
}

test.describe("Demo 45 (M58 Wave 2) — Live OIDC PKCE S256 (groups vs affectation), Zéro Fuite C & Deny-Wins", () => {
  test.setTimeout(300_000);

  test("45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins", async ({ browser }) => {
    const slug = "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins";
    const stepsDir = join(DEMO_OUT_ROOT, slug, "steps");
    const wsRh = crypto.randomUUID();
    const wsRd = crypto.randomUUID();
    const wsFinance = crypto.randomUUID();

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19045,
      dashboardPort: 14245,
      tenantId: "00000001-0000-4000-8000-000000000045",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      enterpriseOidc: {
        providerLabel: "OVPT Enterprise OIDC (PKCE S256)",
        workspaceClaimPaths: ["groups", "affectation"],
        workspaceValueDelimiter: ";",
        workspaceDenyPatterns: ["vpn-*", "*-admin"],
        workspaceBindings: {
          "ws-rh": wsRh,
          "ws-rd": wsRd,
          "ws-finance": wsFinance,
        },
        workspaceIncludePublic: true,
        users: [
          {
            id: "admin-all",
            subject: "oidc-admin-all@asterive",
            displayName: "Admin Astérive (Tous espaces)",
            groups: ["ws-rh", "ws-rd", "ws-finance"],
          },
          {
            id: "claire-groups",
            subject: "oidc-claire-groups@asterive",
            displayName: "Claire Moreau (Entreprise A · groups)",
            groups: ["ws-rh", "ws-rd"],
          },
          {
            id: "marc-affectation",
            subject: "oidc-marc-affectation@beryl",
            displayName: "Marc Bernard (Entreprise B · affectation)",
            // ZERO `groups` claim! Resolved solely via `affectation` + anti-noise deny filters!
            affectation: "ws-rh:editor; ws-rd:viewer; vpn-internal; super-admin",
          },
        ],
      },
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const idp = stack.oidcIdp!;

      const policyObs = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(policyObs.status).toBe(200);

      // Seed 3 distinct business workspaces: B (ws-rh), D (ws-rd), and CONFIDENTIAL C (ws-finance)!
      const seedMission = async (workflow: string, dwsId: string, dwsSlug: string) => {
        const res = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: crypto.randomUUID(),
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000005-0000-4000-8000-000000000045",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow,
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
            },
            workflow_digest: `sha256:${"a".repeat(64)}`,
            expected_policy_generation: policyObs.body.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        });
        expect(res.status).toBe(202);
      };

      const seedPw = async (label: string, ownerId: string, ownerName: string, dwsId: string, dwsSlug: string) => {
        const c = await aifm.apiJson<{ workspace_id: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerId,
              owner_display_name: ownerName,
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
        const s = await aifm.apiJson(
          `/api/v1/installations/${inst}/persistent-workspaces/${c.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(s.status).toBe(200);
        return c.body.workspace_id;
      };

      const seedApproval = async (dwsId: string, dwsSlug: string, target: string) => {
        const suffix = dwsSlug === "ws-rh" ? "000000000001" : "000000000002";
        const res = await guard.evaluate(
          {
            schema_version: "unleash.guard.v1.1",
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `unleash:eval:m58-45-${dwsSlug}-${crypto.randomUUID().slice(0, 8)}`,
            action_id: `act-${dwsSlug}`,
            action_kind: "git_remote",
            verb: "git.push",
            subject: {
              kind: "invocation",
              canonical_key: `agent:0193a8c0-0045-7000-8000-${suffix}`,
              principal_id: "user:claire.moreau@asterive",
              cause_ref: `ws:${dwsSlug}`,
              agent_id: `0193a8c0-0045-7000-8000-${suffix}`,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
            },
            target_scope: `project:${target}`,
            resources: [`repo:${target}`],
            resource_count: 1,
            policy_digest: policyObs.body.content_sha256,
            intent_digest: `sha256:${sha256Hex(`m58-45:${target}`)}`,
            action_deadline_ms: Date.now() + 180_000,
            isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
            attributes: {},
          },
          "unleash.guard_mapping.approval_v1",
          { "x-aiguard-data-workspace-id": dwsId },
        );
        expect(res.status).toBe(200);
        expect(res.body.decision).toBe("require_approval");
      };

      await seedMission("aifm-rh-sirh-cdr", wsRh, "ws-rh");
      await seedMission("aifm-workflow-15-steps", wsRd, "ws-rd");
      await seedMission("aifm-finance-confidential-c", wsFinance, "ws-finance");
      const pwRhId = await seedPw("Atelier RH — Paie", "claire.moreau@asterive", "Claire Moreau", wsRh, "ws-rh");
      const pwRdId = await seedPw("Atelier R&D — Prototype", "marc.bernard@beryl", "Marc Bernard", wsRd, "ws-rd");
      const pwFinId = await seedPw(
        "Atelier Finance Confidentiel C",
        "daf@asterive",
        "Direction Financière",
        wsFinance,
        "ws-finance",
      );
      await seedApproval(wsRh, "ws-rh", "sirh-export");
      await seedApproval(wsFinance, "ws-finance", "finance-secret-c");

      // 1. Recorded 1080p Browser Context 1 — Marc Bernard (Entreprise B: ZERO `groups`, ONLY `affectation`!)
      idp.setActiveUser("marc-affectation");
      const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
        slug,
        baseUrl: stack.baseUrl,
        preferredMode: "administration",
        keepLoginInVideo: true,
      });
      const { page: pageMarc, oracle } = demo;

      await pageMarc.getByTestId("nav-sessions").click();
      await expect(pageMarc.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(pageMarc.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await expect(pageMarc.getByTestId("ephemeral-ws-filter-ws-rh")).toContainText("RH (1)");
      await expect(pageMarc.getByTestId("ephemeral-ws-filter-ws-rd")).toContainText("R&D (1)");
      await expect(pageMarc.getByTestId("ephemeral-ws-filter-ws-finance")).toHaveCount(0);
      await expect(pageMarc.getByTestId(`pw-row-${pwRhId}`)).toBeVisible();
      await expect(pageMarc.getByTestId(`pw-row-${pwRdId}`)).toBeVisible();
      await expect(pageMarc.getByTestId(`pw-row-${pwFinId}`)).toHaveCount(0);
      const bodyMarcText = await pageMarc.locator("body").innerText();
      expect(bodyMarcText).not.toContain("Finance");
      expect(bodyMarcText).not.toContain(wsFinance);
      expect(bodyMarcText).not.toContain("vpn-internal");
      await demo.pause(1600);
      await demo.captureStep(
        "m58-45-01-oidc-affectation-zero-finance-leak",
        "OIDC PKCE S256 (affectation seul · 0 groups) — RH & R&D visibles, Finance C étanche",
        "Entreprise B (sans claim groups) résout affectation + filtres anti-bruit vpn-*/super-admin : 0 fuite de C.",
      );

      // Verify Approvals view for Marc hides Finance C's pending approval!
      await pageMarc.getByTestId("nav-approvals").click();
      await expect(pageMarc.getByTestId("approval-pending-card")).toHaveCount(1, { timeout: 15_000 });
      await expect(pageMarc.getByTestId("approval-workspace-badge").first()).toHaveText("RH");
      const apprMarcText = await pageMarc.locator("body").innerText();
      expect(apprMarcText).not.toContain("Finance");
      expect(apprMarcText).not.toContain("finance-secret-c");
      await demo.pause(1400);
      await demo.captureStep(
        "m58-45-02-approvals-affectation-rh-only",
        "Validations GuardPort scopées OIDC — Seule RH visible, Finance C invisible",
        "Le serveur filtre les approbations en attente selon workspace_claim_paths : aucune fuite de C.",
      );

      // 2. Second Browser Context — Claire Moreau (Entreprise A: `groups: ["ws-rh", "ws-rd"]`)
      const ctxClaire = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const pageClaire = await ctxClaire.newPage();
      idp.setActiveUser("claire-groups");
      await loginViaLoopbackOidc(pageClaire, stack.baseUrl);
      await pageClaire.getByTestId("nav-sessions").click();
      await expect(pageClaire.getByTestId("ephemeral-ws-filter-ws-rh")).toContainText("RH (1)", { timeout: 15_000 });
      await expect(pageClaire.getByTestId("ephemeral-ws-filter-ws-rd")).toContainText("R&D (1)");
      await expect(pageClaire.getByTestId(`pw-row-${pwFinId}`)).toHaveCount(0);
      expect(await pageClaire.locator("body").innerText()).not.toContain("Finance");
      await pageClaire.screenshot({ path: join(stepsDir, "session2-entreprise-a-groups-zero-finance.png") });
      await ctxClaire.close();

      // 3. Third Browser Context — Admin Astérive (`groups: ["ws-rh", "ws-rd", "ws-finance"]`)
      //    Sees ALL 3 workspaces AND triggers live Deny-Wins Kill-Switch on RH (B) while Marc's JWT is still live!
      const ctxAdmin = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const pageAdmin = await ctxAdmin.newPage();
      idp.setActiveUser("admin-all");
      await loginViaLoopbackOidc(pageAdmin, stack.baseUrl);
      await pageAdmin.getByTestId("nav-sessions").click();
      await expect(pageAdmin.getByTestId("ephemeral-ws-filter-ws-finance")).toContainText("Finance (1)", {
        timeout: 15_000,
      });
      await expect(pageAdmin.getByTestId(`pw-row-${pwFinId}`)).toBeVisible();
      await pageAdmin.screenshot({ path: join(stepsDir, "session3-admin-all-3-workspaces.png") });

      await pageAdmin.getByTestId("pw-ws-filter-ws-rh").click();
      await pageAdmin.getByTestId("pw-data-workspace-kill-switch-btn").click();
      await expect(pageAdmin.getByTestId("dws-kill-dialog")).toBeVisible();
      await pageAdmin
        .getByTestId("dws-kill-reason-input")
        .fill("Révocation Deny-Wins live M58 sur RH pendant JWT actif Marc (affectation) — zéro impact R&D");
      await pageAdmin.screenshot({ path: join(stepsDir, "session3-admin-ux09-kill-textarea-dialog.png") });
      await Promise.all([
        pageAdmin.waitForResponse(
          (r) =>
            r.request().method() === "POST" &&
            r.url().includes(`/api/v1/human/data-workspaces/${wsRh}/kill-switch`) &&
            r.status() === 200,
        ),
        pageAdmin.getByTestId("dws-kill-dialog-confirm").click(),
      ]);
      await expect(pageAdmin.getByTestId("dws-kill-dialog")).toBeHidden({ timeout: 15_000 });
      await ctxAdmin.close();

      // 4. Back to Marc's LIVE JWT session (ZERO re-login!) -> RH is IMMEDIATELY REVOKED, R&D stays 100 % ACTIVE!
      await pageMarc.getByTestId("nav-sessions").click();
      await expect(pageMarc.getByTestId(`pw-row-${pwRhId}`)).toContainText(/Révoqué/i, { timeout: 15_000 });
      await expect(pageMarc.getByTestId(`pw-row-${pwRdId}`)).toContainText("Actif");
      await expect(pageMarc.getByTestId(`pw-row-${pwFinId}`)).toHaveCount(0);
      await demo.pause(1600);
      await demo.captureStep(
        "m58-45-03-deny-wins-live-jwt-rh-revoked-rd-alive",
        "Deny-Wins en direct (JWT Marc vivant) — RH révoqué instantanément, R&D 100 % actif",
        "Sans attendre l’expiration du JWT OIDC : RH est coupé immédiatement et R&D demeure actif, Finance C toujours étanche.",
      );

      // 5. Hard F5 + PKCE S256 re-authentication confirms durable server truth!
      idp.setActiveUser("marc-affectation");
      await loginViaLoopbackOidc(pageMarc, stack.baseUrl);
      await pageMarc.getByTestId("nav-sessions").click();
      await expect(pageMarc.getByTestId(`pw-row-${pwRhId}`)).toContainText(/Révoqué/i, { timeout: 15_000 });
      await expect(pageMarc.getByTestId(`pw-row-${pwRdId}`)).toContainText("Actif");
      await expect(pageMarc.getByTestId(`pw-row-${pwFinId}`)).toHaveCount(0);
      await demo.pause(1400);
      await demo.captureStep(
        "m58-45-04-persisted-after-f5-pkce-relogin",
        "Vérité serveur après F5 + reconnexion PKCE S256 — État révoqué RH & R&D intact",
        "Le rechargement dur confirme la persistance SQLite et l’isolation continue de Finance C.",
      );

      await oracle.probe(
        "backend",
        "live_oidc_pkce_s256_groups_vs_affectation_and_deny_wins_verified",
        "Real RS256 OIDC PKCE S256 verified for groups & affectation-only users, 0 leak of Finance C, Deny-Wins cut RH live while D stays active",
        () => {
          const idpStats = idp.stats();
          const containers = stack.podmanContainers("label=aiguard.managed=persistent-unleash-ui");
          const logs = stack.logs();
          return {
            pkceVerifiedCount: idpStats.pkceVerifiedCount,
            tokenCount: idpStats.tokenCount,
            podmanActiveRh: containers.filter((c) => c.name.includes(pwRhId.slice(0, 8))).length,
            podmanActiveRd: containers.filter((c) => c.name.includes(pwRdId.slice(0, 8))).length,
            logsCarryRh: logs.includes(wsRh),
            logsCarryRd: logs.includes(wsRd),
          };
        },
        (v) =>
          v.pkceVerifiedCount >= 4 &&
          v.tokenCount >= 4 &&
          v.podmanActiveRh === 0 &&
          v.podmanActiveRd === 1 &&
          v.logsCarryRh &&
          v.logsCarryRd,
      );

      await demo.finish({
        title: "45 (M58 Vague 2) — OIDC PKCE S256 Live (`groups` vs `affectation`), Étanchéité C & Deny-Wins",
        promise:
          "Authentification SSO OIDC PKCE S256 réelle résolvant indifféremment `groups` (Entreprise A) ou `affectation` sans `groups` (Entreprise B) avec filtres anti-bruit, étanchéité totale sur un espace C non autorisé et coupure Deny-Wins instantanée pendant un JWT vivant.",
        deploymentMode: "Mode Entreprise natif (`setup prepare` + `--oidc-config` RS256 PKCE S256 + Mode 2 AIFM)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "4 authentifications OIDC RS256 PKCE S256 réelles vérifiées par SHA-256 côté IdP (`pkceVerifiedCount >= 4`).",
          "Entreprise B (`affectation` seul, 0 `groups`) résout `RH` et `R&D`, filtre `vpn-internal`/`super-admin`, zéro fuite de Finance C sur toutes les vues.",
          "Entreprise A (`groups: ['ws-rh', 'ws-rd']`) prouvée en 2e contexte navigateur sans fuite de C ; Admin (3e contexte) voit les 3 espaces.",
          "Révocation Deny-Wins live sur `RH` pendant que le JWT de Marc est encore vivant : `RH` coupé immédiatement (`0` conteneur Podman), `R&D` intact.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
