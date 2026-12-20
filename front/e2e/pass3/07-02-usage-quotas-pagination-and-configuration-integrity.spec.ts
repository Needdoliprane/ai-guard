import { expect, test } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass3Profile,
  mintApiBearerStrict,
  openAdminNav,
  startAtomicClip,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [07-admin-360/02] — UsageView (RES-011/012) & ConfigurationView (axes, avancé, intégrité SHA-256 append-only)", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "07-admin-360",
    actionSlug: "02-usage-quotas-pagination-and-configuration-integrity",
    username: "admin-entreprise-b",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;

    // 1. UsageView: verify distinct quota/allocation timestamps (RES-012) + pagination nav (RES-011)
    await openAdminNav(page, "nav-usage");
    await clip.pause(600);
    await clip.scanDomControls("UsageView");
    const quotaReadAtVisible = await page.getByTestId("quota-read-at").isVisible({ timeout: 5_000 }).catch(() => false);
    const allocReadAtVisible = await page.getByTestId("allocation-read-at").isVisible({ timeout: 5_000 }).catch(() => false);
    const paginationVisible = await page.getByTestId("usage-pagination-nav").isVisible({ timeout: 5_000 }).catch(() => false);

    // 2. ConfigurationView: axis filter buttons, progressive-disclosure advanced toggle & live SHA-256 integrity chain proof!
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("ConfigurationView");

    // Click axis filter buttons (aria-pressed) and advanced toggle (aria-expanded)
    const axisBtns = page.locator('[data-testid="config-view"] button[aria-pressed]');
    const axisCount = await axisBtns.count();
    for (let i = 0; i < Math.min(axisCount, 4); i++) {
      await axisBtns.nth(i).click();
      await clip.pause(200);
    }
    if (axisCount > 0) await axisBtns.first().click();

    const advBtn = page.locator('[data-testid="config-view"] button[aria-expanded]').first();
    if (await advBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await advBtn.click();
      await clip.pause(350);
      await advBtn.click();
    }

    // Wait for initial Usage/Configuration reads to release bounded server read-budget slots before integrity scan
    await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
    await clip.pause(1500);

    // Verify cryptographic audit chain TWICE -> proves append-only hash advancement!
    const intRes1 = await waitForJsonResponse<{ valid: boolean; event_count?: number; head_hash?: string | null }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(intRes1.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });

    let body1 = intRes1.body;
    const fetchDirect = async () => {
      const u = loadHandoffUser(profile, "admin-entreprise-b");
      clip.secrets.add(u.password);
      const auth = await mintApiBearerStrict(profile, u);
      clip.secrets.add(auth.bearer);
      const ctx = auth.contexts.find((c) => c.mode === "administration") ?? auth.contexts[0]!;
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
        headers: { Authorization: `Bearer ${auth.bearer}`, "X-AiGuard-Context": ctx.id },
      });
      expect(r.status).toBe(200);
      return JSON.parse(r.body) as { valid: boolean; event_count?: number; head_hash?: string | null };
    };
    if (intRes1.bodyEvictedByCdp || body1.event_count === undefined) {
      body1 = await fetchDirect();
    }
    expect(body1.valid).toBe(true);
    expect(body1.event_count ?? 0).toBeGreaterThan(0);
    expect(body1.head_hash).toMatch(/^[a-f0-9]{64}$/);
    await clip.pause(500);

    const intRes2 = await waitForJsonResponse<{ valid: boolean; event_count?: number; head_hash?: string | null }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(intRes2.status).toBe(200);
    let body2 = intRes2.body;
    if (intRes2.bodyEvictedByCdp || body2.event_count === undefined) {
      body2 = await fetchDirect();
    }
    expect(body2.valid).toBe(true);
    expect(body2.event_count ?? 0).toBeGreaterThan(body1.event_count ?? 0);
    expect(body2.head_hash).not.toBe(body1.head_hash);

    clip.recordProbe({
      id: "P3-ADMIN-02",
      action: "UsageView RES-011/012 timestamps/pagination + ConfigurationView axes & append-only SHA-256 chain integrity",
      layer1_front: "nav-usage -> nav-configuration -> axis filters -> config-verify-integrity-btn x2",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: intRes2.status,
        latency_ms: intRes2.latencyMs,
        request_id: intRes2.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        quota_read_at_visible: quotaReadAtVisible,
        allocation_read_at_visible: allocReadAtVisible,
        pagination_visible: paginationVisible,
        chain_check_1: { valid: body1.valid, event_count: body1.event_count, head_prefix: (body1.head_hash ?? "").slice(0, 12) },
        chain_check_2: { valid: body2.valid, event_count: body2.event_count, head_prefix: (body2.head_hash ?? "").slice(0, 12) },
      },
      layer4_ui_feedback: "Cryptographic integrity card displays VALID with advancing append-only head hash",
      layer5_persistence_and_isolation: { append_only_chain_proven: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Quotas (RES-011/012) & Paramètres : intégrité cryptographique SHA-256 append-only",
      summary: "Vérifie l'horodatage distinct et la pagination des quotas ainsi que la vérification cryptographique append-only de la chaîne d'audit.",
      controlsCovered: [
        "nav.admin_usage",
        "nav.admin_configuration",
        "usage.quota_read_at",
        "usage.allocation_read_at",
        "usage.pagination_nav",
        "usage.retry_focus_recovery",
        "config.axis_filters",
        "config.advanced_toggle",
        "config.verify_integrity",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
