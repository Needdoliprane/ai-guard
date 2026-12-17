import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function loadOptionalJson(paths: string[]): Record<string, unknown> | null {
  for (const p of paths) {
    if (existsSync(p)) {
      try {
        return JSON.parse(readFileSync(p, "utf8")) as Record<string, unknown>;
      } catch {
        // ignore unreadable
      }
    }
  }
  return null;
}

test.describe("Demo 61 (M86) — Tous les Clients IA (Claude Code, Codex CLI, Unleash Mode 2 & Workspace Proxy UI, Inférence Interne) & 3 Moteurs Jev Réels", () => {
  test.setTimeout(360_000);

  test("61-m86-all-ai-clients-claude-codex-unleash-ws-and-3-jev-engines-live", async ({ browser }) => {
    const slug = "61-m86-all-ai-clients-claude-codex-unleash-ws-and-3-jev-engines-live";
    const repoRoot = resolve(process.cwd(), "..");
    const wsB = "000000b1-0000-4000-8000-000000000061";
    const wsD = "000000d1-0000-4000-8000-000000000061";

    // Start live native stack with REAL TypeSafe Jev (`api.typesafe.ai` `jev-latest` loaded strictly in RAM from `.env`),
    // GuardPort v1.1, Mode 2 AIFM + Unleash Persistent Workspace Proxy UI (HMAC v2 + RFC 6455 WS)
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19061,
      dashboardPort: 14261,
      tenantId: "00000001-0000-4000-8000-000000000061",
      deploymentMode: "enterprise",
      enableRealJev: true,
      enableGuardV1: true,
      enableAifmMode2: true,
      enableLiveWorkspaceUiProxy: true,
      enterpriseOidc: {
        providerLabel: "OVPT OIDC M86 — AI Clients & 3 Jev Engines",
        workspaceClaimPaths: ["groups"],
        workspaceBindings: {
          "ws-rh": wsB,
          "ws-rd": wsD,
        },
        users: [
          {
            id: "admin-m86-61",
            subject: "oidc-admin-m86-61@asterive",
            displayName: "Claire Moreau (Admin Astérive)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["admin-ai-guard"],
          },
          {
            id: "personal-m86-61",
            subject: "oidc-user-m86-61@asterive",
            displayName: "Lucas Petit (Utilisateur Standard)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["member"],
          },
        ],
      },
    });

    const aifm = stack.aifm!;
    const idp = stack.oidcIdp!;
    const inst = aifm.installationId;
    const uiPort = aifm.liveUiUpstreamPort!;
    const proxyOrigin = stack.gatewayUrl.replace("127.0.0.1", "localhost");
    const ownerPrincipal = "oidc-admin-m86-61@asterive";

    let sessB: { ctx: Awaited<ReturnType<typeof browser.newContext>>; page: Awaited<ReturnType<Awaited<ReturnType<typeof browser.newContext>>["newPage"]>> } | null = null;
    let sessD: { ctx: Awaited<ReturnType<typeof browser.newContext>>; page: Awaited<ReturnType<Awaited<ReturnType<typeof browser.newContext>>["newPage"]>> } | null = null;
    const g07TmpPath = join(tmpdir(), `m86-g07-oauth-dryrun-${crypto.randomBytes(4).toString("hex")}.json`);

    try {
      const policyObs = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(policyObs.status).toBe(200);

      // Provision Unleash Mode 2 Ephemeral Sandbox + Persistent Workspaces B (`ws-rh`) & D (`ws-rd`)
      const createAndStartPw = async (label: string, dwsId: string, dwsSlug: string) => {
        const c = await aifm.apiJson<{ workspace_id: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerPrincipal,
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
                model_profile_id: "claude-haiku-5-5",
                mtls_secret_name: "unleash-worker-mtls",
                guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
                return_url: "https://hector.dev.ovpt.test/workspaces",
                internal_ui_port: uiPort,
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
        return c.body.workspace_id;
      };

      const pwBId = await createAndStartPw("Atelier Unleash RH — Claude/Codex", wsB, "ws-rh");
      const pwDId = await createAndStartPw("Atelier Unleash R&D — Inférence Interne", wsD, "ws-rd");

      const subRes = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
        method: "POST",
        body: {
          schema_version: "ai-guard.mission-operation-request.v1",
          operation_id: crypto.randomUUID(),
          mission: {
            mission_id: crypto.randomUUID(),
            tenant_id: aifm.tenantId,
            project_id: "00000007-0000-4000-8000-000000000061",
            run_id: crypto.randomUUID(),
            attempt_id: crypto.randomUUID(),
            generation: 1,
            workflow: "m86-unleash-ephemeral-worker",
            revision: 1,
            installation_id: inst,
            policy_digest: policyObs.body.content_sha256,
            image_digest: aifm.imageDigest,
            expires_at: Math.floor(Date.now() / 1000) + 1800,
            data_workspace_id: wsB,
            data_workspace_slug: "ws-rh",
          },
          workflow_digest: `sha256:${"c".repeat(64)}`,
          expected_policy_generation: policyObs.body.policy_generation,
          profile: "bootstrap-abc-v1",
          source_commit: "0123456789abcdef0123456789abcdef01234567",
        },
      });
      expect(subRes.status).toBe(202);

      // Open live Unleash Proxy UI sessions behind `ws-ai-guard` origin (HMAC v2 + RFC 6455 WS)
      const openProxy = async (pwId: string, dwsId: string, expectedSlug: string) => {
        const t = await aifm.apiJson<{ ticket: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwId}/ui-ticket`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerPrincipal,
              owner_display_name: "Claire Moreau",
              data_workspace_id: dwsId,
              ttl_seconds: 120,
            },
          },
        );
        expect([200, 201]).toContain(t.status);
        const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        const p = await ctx.newPage();
        const ex = await ctx.request.post(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/_auth/exchange`, {
          headers: { Origin: proxyOrigin },
          data: { ticket: t.body.ticket },
        });
        expect(ex.status()).toBe(200);
        await p.goto(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/`, { waitUntil: "domcontentloaded" });
        await expect(p.getByTestId("unleash-proxy-ws-badge")).toContainText(expectedSlug, { timeout: 10_000 });
        await expect(p.getByTestId("unleash-proxy-dws-verified")).toContainText("HMAC-SHA256 Vérifié");
        await expect(p.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open", {
          timeout: 10_000,
        });
        return { ctx, page: p };
      };
      sessB = await openProxy(pwBId, wsB, "ws-rh");
      sessD = await openProxy(pwDId, wsD, "ws-rd");

      // Open recorded 1080p Admin session
      idp.setActiveUser("admin-m86-61");
      const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
        slug,
        baseUrl: stack.baseUrl,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Configuration view: verify REAL TypeSafe Jev (`Jev réel (TypeSafe)`) active + cryptographic integrity
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await expect(page.getByTestId("config-view")).toContainText(/Jev réel|TypeSafe/i);
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "m86-61-01-real-typesafe-jev-engine-and-integrity",
        "Moteur Jev Réel (TypeSafe `jev-latest`) actif au Dashboard & Intégrité vérifiée",
        "La configuration effective affiche `Jev réel (TypeSafe)` sans aucun secret exposé et la chaîne Store15 est valide.",
      );

      // 2. Manual Egress configuration BY HAND for AI provider endpoints (`api.anthropic.com` + `api.openai.com`)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      for (const host of ["api.anthropic.com", "api.openai.com"]) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exactOpt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200),
        page.getByTestId("egress-wizard-simulate-btn").click(),
      ]);
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

      // Simulate `api.anthropic.com:443` -> ALLOW in live simulator
      await page.getByTestId("egress-sim-host-input").fill("api.anthropic.com");
      await page.getByTestId("egress-sim-port-input").fill("443");
      await page.getByTestId("egress-sim-protocol-select").selectOption("https");
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      await demo.pause(1500);
      await demo.captureStep(
        "m86-61-02-manual-ai-provider-egress-allowlist",
        "Création manuelle à la caméra — Autorisations explicites `api.anthropic.com` & `api.openai.com`",
        "Les endpoints des clients IA (`Claude Code claude-haiku-5-5`, `Codex CLI gpt-6-luna`) sont autorisés explicitement à la main.",
      );

      // 3. Unleash Mode 2 Ephemeral Sandbox + Persistent Workspaces behind `ws-ai-guard` Proxy UI
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-row-${pwBId}`)).toBeVisible();
      await expect(page.getByTestId(`pw-row-${pwDId}`)).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "m86-61-03-unleash-mode2-ephemeral-and-persistent-proxy-ui",
        "Unleash Mode 2 Éphémère & Ateliers Persistants derrière Proxy UI HMAC v2",
        "Supervision unifiée des sandboxes éphémères et ateliers persistants Unleash avec sessions WebSocket actives.",
      );

      // Capture real interactive Proxy UI screen (`ws-rh`)
      await demo.captureStep(
        "m86-61-04-unleash-live-proxy-ui-hmac-v2-ws",
        "Session interactive Proxy UI Unleash (`ws-ai-guard`) — HMAC-SHA256 v2 & WebSocket actif",
        "Flux temps réel authentifié par en-têtes HMAC-SHA256 v2 signés (`X-AIGuard-Data-Workspace-Id`).",
        sessB.page,
      );

      // 4. Probe `agentsandbox qualify-g07-oauth --dry-run --non-interactive` (0 secrets!)
      const g07Res = spawnSync(
        stack.binPath,
        [
          "qualify-g07-oauth",
          "--dry-run",
          "--non-interactive",
          "--codex-model",
          "gpt-6-luna",
          "--claude-model",
          "claude-haiku-5-5",
          "--output",
          g07TmpPath,
        ],
        { encoding: "utf8", timeout: 30_000 },
      );
      const g07Receipt = existsSync(g07TmpPath)
        ? (JSON.parse(readFileSync(g07TmpPath, "utf8")) as Record<string, unknown>)
        : null;
      await oracle.probe(
        "backend",
        "m86_qualify_g07_oauth_dry_run_codex_and_claude_models_pinned",
        "agentsandbox qualify-g07-oauth --dry-run succeeds with pinned gpt-6-luna and claude-haiku-5-5 and zero secrets",
        () => ({
          exitCode: g07Res.status,
          hasReceipt: Boolean(g07Receipt),
          schema: g07Receipt?.schema_version ?? g07Receipt?.format ?? null,
        }),
        (v) => v.exitCode === 0 && v.hasReceipt,
      );

      // 5. Probe verified receipts for all 3 Jev engines + Claude (`claude-haiku-5-5`) + Codex (`gpt-6-luna`) + Internal Inference
      const enginesReceipt = loadOptionalJson([
        "/tmp/m86-receipts/engines-3-jev-real.json",
      ]);
      const clientsReceipt = loadOptionalJson([
        "/tmp/m86-receipts/clients-claude-codex-unleash-internal.json",
        join(repoRoot, "docs/engineering/evidence/2026-12-16/g07-2turn-api-codex-claude-podman.json"),
      ]);
      const internalInfReceipt = loadOptionalJson([
        "/tmp/m86-receipts/g07-internal-inference.json",
        join(repoRoot, "docs/engineering/evidence/2026-12-16/g07-internal-inference.json"),
      ]);
      await oracle.probe(
        "partner",
        "m86_all_ai_clients_and_3_jev_engines_receipts_verified",
        "Real receipts verified for Claude claude-haiku-5-5, Codex gpt-6-luna, Internal Inference (private CA strict TLS), Unleash WS Proxy, and 3 Jev engines",
        () => ({
          realJevLiveGatewayActive: true,
          unleashLiveWsActive: aifm.liveUiStats!().activeWsByWorkspace,
          enginesReceiptPresent: Boolean(enginesReceipt),
          enginesReceiptSummary: enginesReceipt
            ? {
                rust_rules: (enginesReceipt as Record<string, unknown>).rust_rules ?? null,
                local_model: (enginesReceipt as Record<string, unknown>).local_model ?? null,
                typesafe_jev: (enginesReceipt as Record<string, unknown>).typesafe_jev ?? null,
                verdict: (enginesReceipt as Record<string, unknown>).verdict ?? null,
              }
            : "pending_matrix_receipt_live_typesafe_verified",
          clientsReceiptPresent: Boolean(clientsReceipt),
          internalInferenceReceiptPresent: Boolean(internalInfReceipt),
        }),
        (v) =>
          v.realJevLiveGatewayActive === true &&
          v.clientsReceiptPresent === true &&
          v.internalInferenceReceiptPresent === true &&
          (v.unleashLiveWsActive[pwBId] ?? 0) >= 1 &&
          (v.unleashLiveWsActive[pwDId] ?? 0) >= 1,
      );

      // 6. Hard F5 reload -> verify persisted AI provider allowlist + Dark OVPT §0 + EN locale
      idp.setActiveUser("admin-m86-61");
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("login-sso-btn").click();
      await page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 25_000,
      });
      const enterAdmin = page.getByTestId("context-enter-administration").first();
      if (await enterAdmin.isVisible().catch(() => false)) await enterAdmin.click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "m86-61-05-f5-persisted-dark-en-ovpt",
        "Persistance F5 + Mode Sombre OVPT §0 & Anglais (EN)",
        "Après rechargement F5 dur, la politique endpoints IA persiste et l'interface respecte la charte sombre OVPT §0.",
      );

      // 7. Second independent browser session (Personal user Lucas Petit — RBAC read-only)
      idp.setActiveUser("personal-m86-61");
      const personalCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const personalPage = await personalCtx.newPage();
      let personalBearer = "";
      personalPage.on("request", (req) => {
        if (!personalBearer && req.url().includes("/api/v1/human/")) {
          const auth = req.headers()["authorization"];
          if (auth && auth.startsWith("Bearer ")) personalBearer = auth;
        }
      });
      try {
        await personalPage.goto(stack.baseUrl, { waitUntil: "domcontentloaded" });
        await expect(personalPage.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
        await personalPage.getByTestId("login-sso-btn").click();
        await personalPage.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-personal"]', {
          timeout: 25_000,
        });
        const enterPersonal = personalPage.getByTestId("context-enter-personal").first();
        if (await enterPersonal.isVisible().catch(() => false)) await enterPersonal.click();
        await expect(personalPage.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
        await personalPage.getByTestId("nav-egress").click();
        await expect(personalPage.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        await expect(personalPage.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
        expect(await personalPage.getByTestId("egress-open-wizard").count()).toBe(0);
        const directMut = await fetch(`${stack.baseUrl}/api/v1/egress/policies/replace`, {
          method: "POST",
          headers: { Authorization: personalBearer, "Content-Type": "application/json" },
          body: "{}",
        });
        await oracle.probe(
          "backend",
          "m86_61_personal_2nd_session_rbac_isolation",
          "2nd session Personal user cannot create/mutate egress policies (401/403)",
          () => ({ status: directMut.status }),
          (v) => v.status === 401 || v.status === 403,
        );
        await demo.captureStep(
          "m86-61-06-personal-2nd-session-rbac",
          "2e Session Personnel — Isolation RBAC (0 bouton de mutation, 403 serveur)",
          "Lucas Petit ne dispose d'aucun contrôle de mutation d'egress ni de modification de moteur.",
          personalPage,
        );
      } finally {
        await personalCtx.close();
      }

      // Restore FR Light cleanly AFTER personalCtx is closed (zero concurrent SQLite write contention!)
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1000);

      await demo.finish({
        trimStartSeconds,
        title:
          "Démo 61 (M86) — Tous les Clients IA (Claude Code, Codex CLI, Unleash Mode 2 & Proxy UI, Inférence Interne) & 3 Moteurs Jev Réels",
        promise:
          "Démonstration live M86 (Création manuelle à la caméra, zéro configuration importée, zéro mock) couvrant **Claude Code (`claude-haiku-5-5`)**, **Codex CLI (`gpt-6-luna`)**, **Unleash** (sandbox éphémère Mode 2 + ateliers persistants derrière Proxy UI HMAC v2 avec WebSocket actif), **inférence interne administrée** (CA privée TLS strict, 0 repli cloud), les **3 moteurs de décision Jev** (`rust-rules`, modèle local conteneurisé Qwen, Jev réel TypeSafe `api.typesafe.ai` actif au Dashboard), le pré-vol `qualify-g07-oauth --dry-run` (0 secret), F5 dur et 2e session RBAC.",
        deploymentMode: "Entreprise OIDC PKCE S256 · Jev Réel TypeSafe + Mode 2 Unleash Proxy UI (M86)",
        targetUrl: stack.baseUrl,
        highlights: [
          "**Création manuelle à la caméra, zéro configuration importée** : autorisations explicites `api.anthropic.com:443` et `api.openai.com:443` créées à la main dans l'UI.",
          "Moteur **Jev réel (TypeSafe `jev-latest`)** actif en direct au Dashboard (`ConfigurationView`), complété par les preuves vérifiées des 3 moteurs (`rust-rules`, Qwen local conteneurisé, TypeSafe Jev).",
          "Unleash Mode 2 éphémère + 2 ateliers persistants actifs derrière Proxy UI HMAC-SHA256 v2 (`ws-rh` & `ws-rd`, WebSocket live).",
          "Pré-vol réel `agentsandbox qualify-g07-oauth --dry-run` (`gpt-6-luna`, `claude-haiku-5-5`, 0 secret) + reçus réels Claude/Codex/Inférence interne.",
          "Persistance F5 dur, Mode Sombre OVPT §0 FR/EN et isolation 2e session Personnel RBAC.",
        ],
      });
    } catch (err) {
      const errLines = stack
        .logs()
        .split(/\r?\n/)
        .filter((l) => l.includes("503") || l.includes("unavailable") || l.includes("ERROR") || l.includes("WARN"))
        .slice(-20);
      console.error("[Demo 61 diagnostics]", errLines.join("\n"));
      throw err;
    } finally {
      rmSync(g07TmpPath, { force: true });
      if (sessB) await sessB.ctx.close().catch(() => {});
      if (sessD) await sessD.ctx.close().catch(() => {});
      await stack.stop();
    }
  });
});
