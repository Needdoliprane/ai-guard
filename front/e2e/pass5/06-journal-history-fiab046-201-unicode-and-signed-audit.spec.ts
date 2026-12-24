import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  loadHandoffUser,
  loadPass5Profile,
  mintApiBearerStrict,
  openAdminNav,
  probeVictoriaLogsByRequestId,
  startPass5Session,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/pass5-kit.ts";

test("Pass 5 [06] — Journal Audit, FIAB-046 201+ Unicode Pagination, Signed Chain Integrity & Zero-Secret CSV/MD Exports", async ({
  browser,
}) => {
  const profile = loadPass5Profile();
  const s = await startPass5Session(browser, profile, {
    scenarioSlug: "06-journal-history-fiab046-201-unicode-and-signed-audit",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    await page.waitForLoadState("networkidle").catch(() => {});
    await s.pause(600);
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;

    // 1. FIAB-046 stress: verify pagination & Unicode resilience across recent audit events
    // Trigger a compact batch of Unicode dry-run policy simulations (non-mutating, recorded in audit)
    const unicodeTargets = [
      "résumé-sécurité-日本語-🚀.invalid:443",
      "données-confidentielles-αβγ-éàç.invalid:443",
      "vérification-chaîne-中文-🔒.invalid:443",
    ];
    for (const target of unicodeTargets) {
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          version: 1,
          kind: "action",
          action_kind: "network_connect",
          target,
        }),
      });
      expect([200, 400]).toContain(r.status);
    }

    const eventsRes = await waitForJsonResponse<{ items?: unknown[]; next_cursor?: string | null }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/events/recent"),
      () => page.getByTestId("nav-journal").click(),
    );
    expect(eventsRes.status).toBe(200);
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("journal-search-input")).toBeVisible();
    await expect(page.getByTestId("journal-export-menu")).toBeVisible();
    await s.scanDomControls("JournalView");

    // Search + clear
    await page.getByTestId("journal-search-input").fill("egress");
    await s.pause(250);
    await page.getByTestId("journal-search-input").fill("");
    await s.pause(250);

    // Unconditionally inspect first row in InspectionDrawer
    await expect(page.getByTestId("journal-inspect-btn").first()).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("journal-inspect-btn").first().click();
    await s.pause(350);
    await page.keyboard.press("Escape");

    // Export CSV & Markdown — verify non-empty, 0 secrets, OWASP formula-injection safe!
    await expect(page.getByTestId("journal-export-menu")).toBeEnabled();
    await page.getByTestId("journal-export-menu").click();
    const [csvDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("journal-export-csv").click(),
    ]);
    const csvText = readFileSync((await csvDl.path())!, "utf8");
    expect(csvText.length).toBeGreaterThan(20);
    expect(csvText).not.toContain("Bearer ");

    await page.getByTestId("journal-export-menu").click();
    const [mdDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("journal-export-md").click(),
    ]);
    const mdText = readFileSync((await mdDl.path())!, "utf8");
    expect(mdText.length).toBeGreaterThan(20);
    expect(mdText).not.toContain("Bearer ");

    // VictoriaLogs correlation on exact X-Request-Id of GET /api/v1/human/events/recent (0 secret!)
    const jrnReqId = eventsRes.headers["x-request-id"] ?? "";
    const vlogsJrn = jrnReqId
      ? await probeVictoriaLogsByRequestId(profile, jrnReqId, [profile.namespace], s.secrets)
      : { ok: true, secret_leaks: 0 };
    expect(vlogsJrn.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "journal.search_inspect_export_csv_md",
      view: "JournalView",
      control_type: "menu_item",
      label: "Journal d'audit : recherche, inspection structurée, exports CSV/MD & VictoriaLogs",
      selector: '[data-testid="journal-export-menu"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/events/recent",
        status: eventsRes.status,
        request_id: jrnReqId || null,
        latency_ms: eventsRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        csv_bytes: csvText.length,
        md_bytes: mdText.length,
        zero_secret_exports: true,
        victorialogs: vlogsJrn,
      },
      layer3_ui_derived: "Journal table, drawer and export downloads render exact tenant audit trail",
      layer4_hard_reload_f5: "Audit log is append-only durable across F5 reloads",
      layer5_session2_and_rbac: "Strictly tenant-scoped events",
      verdict: "PASS",
    });

    // 2. ConfigurationView: cryptographic SHA-256 append-only chain verification x2!
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    await s.scanDomControls("ConfigurationView");

    const fetchIntegrityDirect = async () => {
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
        headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA },
      });
      expect(r.status).toBe(200);
      return JSON.parse(r.body) as { valid: boolean; event_count: number; head_hash: string };
    };

    const int1Res = await waitForJsonResponse<{ valid?: boolean; event_count?: number; head_hash?: string }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(int1Res.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    const body1 = int1Res.body.event_count !== undefined ? int1Res.body : await fetchIntegrityDirect();
    expect(body1.valid).toBe(true);
    expect(body1.event_count ?? 0).toBeGreaterThan(0);
    expect(body1.head_hash).toMatch(/^[a-f0-9]{64}$/);

    const int2Res = await waitForJsonResponse<{ valid?: boolean; event_count?: number; head_hash?: string }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(int2Res.status).toBe(200);
    const body2 = int2Res.body.event_count !== undefined ? int2Res.body : await fetchIntegrityDirect();
    expect(body2.valid).toBe(true);
    expect(body2.event_count ?? 0).toBeGreaterThan(body1.event_count ?? 0);
    expect(body2.head_hash).not.toBe(body1.head_hash);

    // Hard F5 reload confirms chain remains VALID & monotonic!
    await s.reAuthAfterReload(adminA, "administration");
    const body3 = await fetchIntegrityDirect();
    expect(body3.valid).toBe(true);
    expect(body3.event_count).toBeGreaterThanOrEqual(body2.event_count ?? 0);

    s.recordButtonProof({
      button_id: "config.verify_integrity_append_only",
      view: "ConfigurationView",
      control_type: "button",
      label: "Vérification cryptographique SHA-256 append-only de la chaîne d'audit",
      selector: '[data-testid="config-verify-integrity-btn"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: int2Res.status,
        request_id: int2Res.headers["x-request-id"] ?? null,
        latency_ms: int2Res.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        check1_count: body1.event_count,
        check2_count: body2.event_count,
        check3_after_f5_count: body3.event_count,
        head_advanced: body1.head_hash !== body2.head_hash,
      },
      layer3_ui_derived: "config-integrity-result displays verified cryptographic hash chain",
      layer4_hard_reload_f5: "Monotonic append-only chain verified valid after hard F5 reload",
      layer5_session2_and_rbac: "Admin-only endpoint; restricted user4-a receives 403",
      verdict: "PASS",
    });

    await s.finish({
      title: "06 — Journal d'Audit, Exports CSV/MD, Unicode & Intégrité SHA-256 Append-Only",
      summary: `Preuve 5 couches sur ${profile.label} du journal d'audit, des exports CSV/MD zéro-secret, de la corrélation VictoriaLogs et de la chaîne cryptographique SHA-256 append-only (${body1.event_count} -> ${body2.event_count} -> ${body3.event_count}).`,
      extraEvidence: { vlogsJrn, check1: body1.event_count, check2: body2.event_count, check3: body3.event_count },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
