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
    const [commitRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace")),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    expect(commitRes.status()).toBe(200);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("registry.npmjs.org")).toBeVisible({ timeout: 15_000 });
    await session.captureStep(
      "entreprise-a-private-rule",
      "Règle dédiée Entreprise A (registry.npmjs.org)",
      "Politique créée manuellement dans le tenant Entreprise A.",
    );

    // 3. Layer 5 — Open isolated 2nd BrowserContext as Entreprise B (`admin-entreprise-b`) -> ZERO leak of Entreprise A!
    const userB = loadHandoffUser(profile, "admin-entreprise-b");
    session.secrets.add(userB.password);
    const handoverB = await preAuthenticateOidcStrict(profile, userB);
    const ctxB = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    let bSawA = true;
    try {
      await ctxB.addCookies(handoverB.cookies);
      await ctxB.addInitScript((token: string) => {
        if (
          window.location.pathname === "/auth/oidc/complete" &&
          !window.sessionStorage.getItem("__m131_b_redeemed")
        ) {
          window.sessionStorage.setItem("__m131_b_redeemed", "1");
          window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
        }
      }, handoverB.correlationToken);
      const pageB = await ctxB.newPage();
      await pageB.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
      await pageB.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 25_000,
      });
      const enterB = pageB.getByTestId("context-enter-administration").first();
      if (await enterB.isVisible({ timeout: 2_000 }).catch(() => false)) await enterB.click();
      await expect(pageB.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
      await pageB.getByTestId("nav-egress").click();
      await expect(pageB.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
      await pageB.waitForTimeout(1200);
      bSawA = await pageB.getByText("registry.npmjs.org").isVisible().catch(() => false);
      expect(bSawA, "TENANT LEAK: Entreprise B saw Entreprise A's egress rule!").toBe(false);
      await session.captureStep(
        "entreprise-b-isolated",
        "Isolation stricte — Entreprise B ne voit rien d'Entreprise A",
        "Entreprise B (Boréal) dans une session indépendante : 0 règle ni donnée d'Entreprise A visible.",
        pageB,
      );
    } finally {
      await ctxB.close();
    }

    // 4. Layer 5 — Direct API Cross-Tenant & RBAC Negative Probes (Bearer A with Context B -> 403; Viewer write -> 403)
    const apiA = await mintApiBearerStrict(profile, loadHandoffUser(profile, "admin-entreprise-a"));
    const apiB = await mintApiBearerStrict(profile, userB);
    const viewerUser = loadHandoffUser(profile, "user4-a");
    session.secrets.add(viewerUser.password);
    const apiViewer = await mintApiBearerStrict(profile, viewerUser);
    session.secrets.add(apiA.bearer);
    session.secrets.add(apiB.bearer);
    session.secrets.add(apiViewer.bearer);

    const ctxIdB = apiB.contexts.find((c) => c.mode === "administration")?.id ?? apiB.contexts[0]?.id ?? "";
    const crossTenantProbe = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/egress/policies`, profile.caFile, {
      headers: {
        Authorization: `Bearer ${apiA.bearer}`,
        "X-AiGuard-Context": ctxIdB,
      },
    });
    expect(crossTenantProbe.status).toBe(403);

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
    await page.getByTestId("egress-policy-actions-menu").first().click();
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
        entreprise_b_saw_entreprise_a_rule: bSawA,
        cross_tenant_bearer_context_status: crossTenantProbe.status,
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
