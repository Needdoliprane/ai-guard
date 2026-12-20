import { expect, test, type BrowserContext } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass3Profile,
  preAuthenticateOidcStrict,
  startAtomicClip,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [01-login-contexts/03] — P2-CONC-01 LIVE : 3 contextes OIDC concurrents sur SQLite NFSv4.1 (0 carte périmée, 0 403/500)", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "01-login-contexts",
    actionSlug: "03-p2-conc-01-live-3-concurrent-oidc-contexts",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  const extraContexts: BrowserContext[] = [];
  try {
    const { page } = clip;
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

    const users = [
      { username: "admin-entreprise-a", mode: "administration" as const },
      { username: "admin-entreprise-b", mode: "administration" as const },
      { username: "user4-a", mode: "personal" as const },
    ];

    const t0 = Date.now();
    // Phase 1: Execute 3 simultaneous real OIDC PKCE /start + Keycloak + /callback handovers in parallel!
    const handovers = await Promise.all(
      users.map(async (u) => {
        const creds = loadHandoffUser(profile, u.username);
        clip.secrets.add(creds.password);
        const h = await preAuthenticateOidcStrict(profile, creds);
        return { ...u, handover: h };
      }),
    );

    // Phase 2: Open 3 independent BrowserContexts simultaneously redeeming /auth/oidc/complete -> /identity -> enter context -> summary read!
    const concurrentResults = await Promise.all(
      handovers.map(async (entry, idx) => {
        const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        extraContexts.push(ctx);
        await ctx.addCookies(entry.handover.cookies);
        await ctx.addInitScript(
          ({ token, key }: { token: string; key: string }) => {
            if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem(key)) {
              window.sessionStorage.setItem(key, "1");
              window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
            }
          },
          { token: entry.handover.correlationToken, key: `__p3_conc_${idx}` },
        );
        const p = await ctx.newPage();
        const httpStatuses: Array<{ path: string; status: number }> = [];
        let spurious403ContextRevoked = 0;
        let http500Count = 0;
        p.on("response", async (r) => {
          const urlPath = new URL(r.url()).pathname;
          if (urlPath.startsWith("/api/") || urlPath.startsWith("/auth/")) {
            httpStatuses.push({ path: urlPath, status: r.status() });
            if (r.status() === 500) http500Count += 1;
            if (r.status() === 403 && urlPath.startsWith("/api/v1/human/")) {
              const txt = await r.text().catch(() => "");
              if (txt.includes("context_revoked")) spurious403ContextRevoked += 1;
            }
          }
        });

        await p.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
        await p.waitForSelector(
          `[data-testid="primary-nav"], [data-testid="context-enter-${entry.mode}"], [data-testid="context-enter-personal"]`,
          { timeout: 30_000 },
        );
        const enterBtn = p.getByTestId(`context-enter-${entry.mode}`).first();
        if (await enterBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
          await enterBtn.click();
        } else {
          const fallback = p.getByTestId("context-enter-personal").first();
          if (await fallback.isVisible({ timeout: 2_000 }).catch(() => false)) await fallback.click();
        }
        await expect(p.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
        await p.getByTestId("nav-refresh-btn").click();
        await p.waitForTimeout(800);

        const visibleContextRevokedBanner = await p
          .getByText(/context_revoked|accès.*révoqué|session.*expirée/i)
          .isVisible()
          .catch(() => false);

        return {
          username: entry.username,
          mode: entry.mode,
          landed_on_primary_nav: true,
          spurious_403_context_revoked: spurious403ContextRevoked,
          http_500_count: http500Count,
          visible_stale_banner: visibleContextRevokedBanner,
          api_calls_observed: httpStatuses.length,
        };
      }),
    );

    // While all 3 concurrent peers completed OIDC admission, verify the original main page ALSO still operates with 0 context retirement!
    await clip.pause(1500);
    const [mainRefreshRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes("/api/v1/human/summary"), { timeout: 25_000 }),
      page.getByTestId("nav-refresh-btn").click(),
    ]);
    const totalLatencyMs = Date.now() - t0;
    expect(mainRefreshRes.status()).toBe(200);
    await expect(page.getByTestId("primary-nav")).toBeVisible();

    for (const r of concurrentResults) {
      expect(r.landed_on_primary_nav, `${r.username} failed to reach primary-nav`).toBe(true);
      expect(r.spurious_403_context_revoked, `P2-CONC-01 regression: spurious 403 context_revoked for ${r.username}`).toBe(0);
      expect(r.http_500_count, `Unexpected HTTP 500 for ${r.username}`).toBe(0);
      expect(r.visible_stale_banner, `Stale context banner visible for ${r.username}`).toBe(false);
    }

    clip.recordProbe({
      id: "P3-CONC-01",
      action: "P2-CONC-01 live proof: 3 concurrent OIDC browser contexts + active main session under SQLite NFSv4.1",
      layer1_front: "3 concurrent /auth/oidc/complete -> context-enter-* -> nav-refresh-btn alongside active Admin A session",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/summary",
        status: mainRefreshRes.status(),
        latency_ms: totalLatencyMs,
        request_id: mainRefreshRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { concurrent_peers: concurrentResults },
      layer4_ui_feedback: "All 4 active OIDC sessions stay valid; 0 stale context cards, 0 spurious 403 context_revoked",
      layer5_persistence_and_isolation: {
        p2_conc_01_resolved_live: true,
        concurrent_users_passed: concurrentResults.length,
      },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Preuve live P2-CONC-01 : 3 contextes OIDC concurrents sur SQLite NFSv4.1",
      summary: "3 navigateurs isolés s'authentifient simultanément pendant qu'une 4e session rafraîchit sa vue : zéro carte périmée, zéro 403 context_revoked, zéro 500.",
      controlsCovered: ["p2_conc_01.concurrent_oidc_admission", "nav.refresh"],
      extraEvidence: { concurrent_results: concurrentResults },
    });
  } finally {
    for (const c of extraContexts) {
      await c.close().catch(() => {});
    }
    await clip.context.close().catch(() => {});
  }
});
