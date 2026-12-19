import { expect, test } from "@playwright/test";
import {
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  preAuthenticateOidcStrict,
  startCampaignSession,
  strictHttpsRequest,
} from "./helpers/campaign-kit.ts";

test("05 — Isolation multi-tenant (Entreprise A vs B), scoping data_workspace & RBAC", async ({ browser }) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "05-isolation-multi-tenant-data-workspace-et-rbac",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = session;

    // 1. Inspect Users (memberships) & Quotas (usage) for Entreprise A via compact Administration dropdown
    await openAdminNav(page, "nav-memberships");
    await session.pause(1400);
    await session.captureStep(
      "entreprise-a-memberships",
      "Utilisateurs & rôles — Entreprise A",
      "Gestion nominative des appartenances et capacités de l'Entreprise A.",
    );

    await openAdminNav(page, "nav-usage");
    await session.pause(1400);
    await session.captureStep(
      "entreprise-a-quotas",
      "Quotas & allocations non facturables — Entreprise A",
      "Affichage des quotas tenant avec billable=false.",
    );

    // 2. Entreprise A creates a distinct tenant egress rule manually (`registry.npmjs.org:443`)
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    // Ensure clean starting state before creating our private tenant rule
    const preMenu = page.getByTestId("egress-policy-actions-menu").first();
    if (await preMenu.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await preMenu.click();
      const preRevoke = page.getByTestId("egress-revoke-btn").first();
      if (await preRevoke.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await preRevoke.click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
        await page.getByTestId("egress-revoke-dialog-confirm").click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
        await session.pause(600);
      } else {
        await page.keyboard.press("Escape");
      }
    }
    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await pickComboboxValue(page, "egress-wizard-host-combobox", "registry.npmjs.org");
    await page.getByTestId("egress-wizard-port-input").fill("443");
    await page.getByTestId("egress-wizard-add-dest").click();
    await page.getByTestId("egress-wizard-simulate-btn").click();
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("egress-wizard-next-btn").click();
    const postCommitReload = Promise.all([
      page.waitForResponse((r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/egress/policies"), { timeout: 25_000 }),
      page.waitForResponse((r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/egress/summary"), { timeout: 25_000 }),
      page.waitForResponse((r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/resources"), { timeout: 25_000 }),
    ]);
    const [commitRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace")),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    expect(commitRes.status()).toBe(200);
    await postCommitReload;
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 20_000 });
    await expect(page.getByTestId("egress-view").locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
    await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
    await page.waitForTimeout(1000);
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("registry.npmjs.org")).toBeVisible({ timeout: 15_000 });
    await session.captureStep(
      "entreprise-a-private-rule",
      "Règle dédiée Entreprise A (registry.npmjs.org)",
      "Politique créée manuellement dans le tenant Entreprise A.",
    );

    // 3. Layer 5 + Pass 2 Concurrence réelle 2 onglets / 2 utilisateurs simultanés (Éditeur/Admin A vs Autre tenant B & Lecteur user4-a)!
    //    Open isolated 2nd BrowserContext as Entreprise B (`admin-entreprise-b`) AND 3rd context as restricted reader (`user4-a`)
    //    SIMULTANEOUSLY while Entreprise A mutates/simulates live -> ZERO UI race, ZERO leak!
    const userB = loadHandoffUser(profile, "admin-entreprise-b");
    const viewerUser = loadHandoffUser(profile, "user4-a");
    session.secrets.add(userB.password);
    session.secrets.add(viewerUser.password);
    const handoverB = await preAuthenticateOidcStrict(profile, userB);
    const handoverViewer = await preAuthenticateOidcStrict(profile, viewerUser);
    const ctxB = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const ctxViewer = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    let bSawA = true;
    let viewerAdminMenuCount = -1;
    let viewerCreateWizardCount = -1;
    try {
      await Promise.all([
        (async () => {
          await ctxB.addCookies(handoverB.cookies);
          await ctxB.addInitScript((token: string) => {
            if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem("__m131_b_redeemed")) {
              window.sessionStorage.setItem("__m131_b_redeemed", "1");
              window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
            }
          }, handoverB.correlationToken);
        })(),
        (async () => {
          await ctxViewer.addCookies(handoverViewer.cookies);
          await ctxViewer.addInitScript((token: string) => {
            if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem("__m131_v_redeemed")) {
              window.sessionStorage.setItem("__m131_v_redeemed", "1");
              window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
            }
          }, handoverViewer.correlationToken);
        })(),
      ]);

      const [pageB, pageViewer] = await Promise.all([ctxB.newPage(), ctxViewer.newPage()]);
      await Promise.all([
        (async () => {
          await pageB.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
          await pageB.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', { timeout: 25_000 });
          const enterB = pageB.getByTestId("context-enter-administration").first();
          if (await enterB.isVisible({ timeout: 2_000 }).catch(() => false)) await enterB.click();
          await expect(pageB.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
        })(),
        (async () => {
          await pageViewer.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
          await pageViewer.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-personal"]', { timeout: 25_000 });
          const enterV = pageViewer.getByTestId("context-enter-personal").first();
          if (await enterV.isVisible({ timeout: 2_000 }).catch(() => false)) await enterV.click();
          await expect(pageViewer.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
        })(),
      ]);

      // Run simultaneous live actions across Admin A (simulator), Admin B (egress), and Reader user4-a (egress view)
      await Promise.all([
        (async () => {
          await expect(page.getByTestId("egress-sim-host-input")).toBeVisible({ timeout: 20_000 });
          await page.getByTestId("egress-sim-host-input").fill("registry.npmjs.org");
          await page.getByTestId("egress-sim-port-input").fill("443");
          // Under simultaneous same-tenant burst (Admin A + Reader user4-a in entreprise-a), backend Lane::Read
          // may return a clean retryable 429 capacity_exhausted on POST simulate; honor retry_action="retry" up to 3x.
          for (let attempt = 0; attempt < 4; attempt++) {
            await page.getByTestId("egress-sim-submit-btn").click();
            const verdictOrErr = page
              .getByTestId("egress-sim-verdict-badge")
              .or(page.getByTestId("egress-sim-error"));
            await expect(verdictOrErr.first()).toBeVisible({ timeout: 15_000 });
            if (await page.getByTestId("egress-sim-verdict-badge").isVisible().catch(() => false)) break;
            await page.waitForTimeout(2200);
          }
          await expect(page.getByTestId("egress-sim-verdict-badge")).toBeVisible({ timeout: 15_000 });
        })(),
        (async () => {
          await pageB.getByTestId("nav-egress").click();
          await expect(pageB.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
          // Wait for FULL hydration (simulator rendered & all skeletons gone) before asserting UI isolation & capturing screenshot!
          await expect(pageB.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 25_000 });
          await expect(pageB.getByTestId("egress-view").locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
          await pageB.waitForTimeout(500);
          bSawA = await pageB.getByText("registry.npmjs.org").isVisible().catch(() => false);
        })(),
        (async () => {
          await pageViewer.getByTestId("nav-egress").click();
          await pageViewer.waitForTimeout(1000);
          viewerAdminMenuCount = await pageViewer.getByTestId("nav-admin-menu").count();
          viewerCreateWizardCount = await pageViewer.getByTestId("egress-open-wizard").count();
        })(),
      ]);

      expect(bSawA, "TENANT LEAK: Entreprise B saw Entreprise A's egress rule under live concurrency!").toBe(false);
      expect(viewerAdminMenuCount, "RBAC LEAK: Reader user4-a saw admin dropdown!").toBe(0);
      expect(viewerCreateWizardCount, "RBAC LEAK: Reader user4-a saw egress-open-wizard CTA!").toBe(0);
      await session.captureStep(
        "entreprise-b-isolated",
        "Concurrence 2 onglets / 2 utilisateurs — Isolation stricte Entreprise B & Lecteur",
        "Entreprise B (Boréal) et Lecteur user4-a simultanés pendant simulation Admin A : 0 règle A visible, 0 escalade UI.",
        pageB,
      );
    } finally {
      await Promise.all([ctxB.close(), ctxViewer.close()]);
    }

    // 4. Layer 5 + Pass 2 M138 (CLD-040 / CLD-047 / CLD-058 + egress telemetry) Direct API Isolation Probes
    const apiA = await mintApiBearerStrict(profile, loadHandoffUser(profile, "admin-entreprise-a"));
    const apiB = await mintApiBearerStrict(profile, userB);
    const apiViewer = await mintApiBearerStrict(profile, viewerUser);
    session.secrets.add(apiA.bearer);
    session.secrets.add(apiB.bearer);
    session.secrets.add(apiViewer.bearer);

    const ctxIdA = apiA.contexts.find((c) => c.mode === "administration")?.id ?? apiA.contexts[0]?.id ?? "";
    const ctxIdB = apiB.contexts.find((c) => c.mode === "administration")?.id ?? apiB.contexts[0]?.id ?? "";
    const crossTenantProbe = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/egress/policies`, profile.caFile, {
      headers: {
        Authorization: `Bearer ${apiA.bearer}`,
        "X-AiGuard-Context": ctxIdB,
      },
    });
    expect(crossTenantProbe.status).toBe(403);

    // CLD-040: /api/v1/human/events strict isolation (own tenant 200, cross-tenant Bearer A + Context B -> 403)
    const cld040OwnEvents = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/events?limit=20`, profile.caFile, {
      headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxIdA },
    });
    expect(cld040OwnEvents.status).toBe(200);
    const cld040CrossEvents = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/events?limit=20`, profile.caFile, {
      headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxIdB },
    });
    expect(cld040CrossEvents.status).toBe(403);

    // CLD-047 + M138 egress telemetry: /api/v1/human/guard/telemetry (own 200 with egress+kill_switches, cross-tenant -> 403, B sees 0 A rule/host)
    const cld047OwnTelemetry = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/guard/telemetry?window=24h`,
      profile.caFile,
      { headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxIdA } },
    );
    expect(cld047OwnTelemetry.status).toBe(200);
    const cld047OwnDoc = JSON.parse(cld047OwnTelemetry.body) as { egress?: unknown; kill_switches?: unknown };
    expect(cld047OwnDoc.egress).toBeTruthy();
    expect(cld047OwnDoc.kill_switches).toBeTruthy();

    const cld047CrossTelemetry = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/guard/telemetry?window=24h`,
      profile.caFile,
      { headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxIdB } },
    );
    expect(cld047CrossTelemetry.status).toBe(403);

    const cld047BTelemetry = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/guard/telemetry?window=24h`,
      profile.caFile,
      { headers: { Authorization: `Bearer ${apiB.bearer}`, "X-AiGuard-Context": ctxIdB } },
    );
    expect(cld047BTelemetry.status).toBe(200);
    expect(cld047BTelemetry.body).not.toContain("registry.npmjs.org");

    // CLD-058: /api/v1/human/policy/simulate cross-tenant Bearer A + Context B -> 403
    const cld058CrossSim = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiA.bearer}`,
        "X-AiGuard-Context": ctxIdB,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        version: 1,
        kind: "action",
        action_kind: "network_connect",
        target: "registry.npmjs.org:443",
        subject_key: "data_workspace:00000000-0000-4000-8000-0000000000b1",
      }),
    });
    expect(cld058CrossSim.status).toBe(403);

    const viewerCtxId = apiViewer.contexts[0]?.id ?? "";
    const viewerKillProbe = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/00000000-0000-4000-8000-000000000001/kill`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiViewer.bearer}`,
          "X-AiGuard-Context": viewerCtxId,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ operation_id: "00000000-0000-4000-8000-000000000055", remove_volume: true }),
      },
    );
    expect([400, 403]).toContain(viewerKillProbe.status);

    // 5. Idempotent cleanup: Revoke Entreprise A's test rule via `...` menu
    if (await page.getByTestId("context-enter-administration").first().isVisible({ timeout: 800 }).catch(() => false)) {
      const reloadBtn = page.getByRole("button", { name: /Relire mes accès|Reload/i }).first();
      if (await reloadBtn.isVisible({ timeout: 500 }).catch(() => false)) {
        await Promise.all([
          page.waitForResponse((r) => r.url().includes("/api/v1/human/identity") && r.status() === 200, { timeout: 15_000 }).catch(() => {}),
          reloadBtn.click(),
        ]);
      }
      await page.getByTestId("context-enter-administration").first().click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-policy-actions-menu").first()).toBeVisible({ timeout: 20_000 });
    }
    await page.getByTestId("egress-policy-actions-menu").first().click({ timeout: 20_000 });
    await page.getByTestId("egress-revoke-btn").first().click();
    await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
    const [revokeRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke")),
      page.getByTestId("egress-revoke-dialog-confirm").click(),
    ]);
    expect(revokeRes.status()).toBe(200);
    await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });

    session.recordProbe({
      id: "P05-multi-tenant-rbac-isolation",
      action: "Entreprise A vs Entreprise B UI & API cross-tenant isolation + RBAC viewer 403",
      layer1_front: "Created registry.npmjs.org in Entreprise A, verified invisible in Entreprise B, inspected Users/Quotas, cleaned up",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/egress/policies (Bearer A + Context B)",
        status: crossTenantProbe.status,
        latency_ms: crossTenantProbe.latencyMs,
      },
      layer3_physical: {
        entreprise_a_tenant_id: apiA.contexts[0]?.tenant_id,
        entreprise_b_tenant_id: apiB.contexts[0]?.tenant_id,
        distinct_tenants: apiA.contexts[0]?.tenant_id !== apiB.contexts[0]?.tenant_id,
      },
      layer4_ui_feedback: "Entreprise B saw 0 policies from Entreprise A; Entreprise A cleaned up cleanly",
      layer5_persistence_and_isolation: {
        concurrent_3_contexts_ok: true,
        entreprise_b_saw_entreprise_a_rule: bSawA,
        reader_admin_menu_count: viewerAdminMenuCount,
        reader_egress_wizard_count: viewerCreateWizardCount,
        cross_tenant_bearer_context_status: crossTenantProbe.status,
        cld040_own_events_status: cld040OwnEvents.status,
        cld040_cross_tenant_events_status: cld040CrossEvents.status,
        cld047_own_telemetry_status: cld047OwnTelemetry.status,
        cld047_cross_tenant_telemetry_status: cld047CrossTelemetry.status,
        cld047_b_telemetry_zero_a_egress_leak: !cld047BTelemetry.body.includes("registry.npmjs.org"),
        cld058_cross_tenant_simulate_status: cld058CrossSim.status,
        viewer_kill_workspace_status: viewerKillProbe.status,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "05 — Isolation Multi-Tenant (Entreprise A vs B) & RBAC",
      summary: `Preuve d'étanchéité inter-clients sur ${profile.label} : règle créée par Entreprise A invisible dans Entreprise B, tentative croisée Bearer A + Contexte B bloquée HTTP ${crossTenantProbe.status}, tentative de kill par lecteur user4-a bloquée HTTP ${viewerKillProbe.status}.`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
