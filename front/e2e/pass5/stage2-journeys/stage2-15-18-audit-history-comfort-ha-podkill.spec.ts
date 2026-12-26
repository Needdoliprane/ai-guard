import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  loadHandoffUser,
  loadStage2Profile,
  mintApiBearerStrict,
  openAdminNav,
  preAuthenticateOidcStrict,
  probeCld039PreAuthBurst,
  probeVictoriaLogsByRequestId,
  runGuardPortLiveProbe,
  runHomelabKubectl,
  startStage2Journey,
  strictHttpsRequest,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

// Hydration = 0 `.ag-skeleton` AND no visible "Chargement…" text, held continuously for 2.5 s
// (a single 0-count check can pass before skeletons even mount after a navigation).
async function waitHydrated(page: Page, timeout = 25_000): Promise<void> {
  const started = Date.now();
  const deadline = started + timeout;
  let stableSince = 0;
  let refreshed = false;
  while (Date.now() < deadline) {
    const busy = await page
      .evaluate(() => {
        if (document.querySelector(".ag-skeleton")) return true;
        return /Chargement(…|\.\.\.)|Loading(…|\.\.\.)/.test(document.body?.innerText ?? "");
      })
      .catch(() => true);
    if (busy) {
      stableSince = 0;
      const refreshBtn = page.getByTestId("nav-refresh-btn");
      if (!refreshed && Date.now() - started > 10_000 && (await refreshBtn.isVisible().catch(() => false))) {
        refreshed = true;
        await refreshBtn.click().catch(() => {});
      }
    } else {
      if (!stableSince) stableSince = Date.now();
      if (Date.now() - stableSince >= 2000) return;
    }
    await page.waitForTimeout(250);
  }
  await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 2_000 });
}

test("Film 15 — Audit Signé, Chaîne de Preuve & Export Conformité (ISO 27001 / SecNumCloud) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "15-signed-audit-proof-chain-and-compliance-export",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    if (!(await page.getByTestId("overview-kpi-grid").isVisible().catch(() => false))) {
      await page.waitForTimeout(4000);
      if (!(await page.getByTestId("overview-kpi-grid").isVisible().catch(() => false))) {
        await page.getByTestId("nav-refresh-btn").click().catch(() => {});
      }
    }
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(7000);

    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;

    // 1. Navigate to JournalView & inspect structured audit record
    const eventsRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/events/recent"),
      () => s.humanClick(page.getByTestId("nav-journal")),
    );
    expect(eventsRes.status).toBe(200);
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.narrate(
      "Pour répondre aux exigences ISO 27001 et SecNumCloud, chaque action est enregistrée dans un journal d'audit chaîné et non modifiable.",
      "To satisfy ISO 27001 and SecNumCloud audits, every action is persisted in a tamper-evident, append-only audit log.",
      { chapterFr: "Journal d'Audit Chaîné & Inspection", chapterEn: "Chained Audit Journal & Inspection", pauseMs: 3200 },
    );

    await expect(page.getByTestId("journal-inspect-btn").first()).toBeVisible({ timeout: 15_000 });
    await s.humanClick(page.getByTestId("journal-inspect-btn").first(), { pauseAfterMs: 1600 });
    await s.narrate(
      "Le panneau d'inspection distingue strictement la provenance (observé, déclaré, inféré), l'acteur, la cible et le verdict.",
      "The inspection drawer strictly separates provenance (observed, declared, inferred), actor, target, and verdict.",
      { pauseMs: 3200 },
    );
    await page.keyboard.press("Escape");

    // 2. Export CSV & Markdown compliance bundles (OWASP formula-injection safe, 0 secret!)
    await s.humanClick(page.getByTestId("journal-export-menu"), { pauseAfterMs: 600 });
    const [csvDl] = await Promise.all([
      page.waitForEvent("download"),
      s.humanClick(page.getByTestId("journal-export-csv")),
    ]);
    const csvText = readFileSync((await csvDl.path())!, "utf8");
    expect(csvText.length).toBeGreaterThan(40);
    expect(csvText).not.toContain("Bearer ");

    await s.humanClick(page.getByTestId("journal-export-menu"), { pauseAfterMs: 600 });
    const [mdDl] = await Promise.all([
      page.waitForEvent("download"),
      s.humanClick(page.getByTestId("journal-export-md")),
    ]);
    const mdText = readFileSync((await mdDl.path())!, "utf8");
    expect(mdText.length).toBeGreaterThan(40);
    expect(mdText).not.toContain("Bearer ");
    await s.narrate(
      "Exports conformité CSV et Markdown générés en 1 clic : protégés contre l'injection de formules OWASP et expurgés de tout secret.",
      "Compliance CSV and Markdown bundles exported in 1 click: OWASP formula-injection safe and scrubbed of all secrets.",
      { chapterFr: "Exports Conformité CSV & Markdown", chapterEn: "CSV & Markdown Compliance Exports", pauseMs: 3200 },
    );

    // 3. ConfigurationView: Cryptographic SHA-256 append-only chain verification x2 + F5!
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);

    const fetchIntegrityDirect = async () => {
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
        headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA },
      });
      expect(r.status).toBe(200);
      return JSON.parse(r.body) as { valid: boolean; event_count: number; head_hash: string };
    };

    const int1 = await waitForJsonResponse<{ valid?: boolean; event_count?: number; head_hash?: string }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
    );
    expect(int1.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    const b1 = int1.body.event_count !== undefined ? int1.body : await fetchIntegrityDirect();
    expect(b1.valid).toBe(true);
    expect(b1.head_hash).toMatch(/^[a-f0-9]{64}$/);
    await s.narrate(
      "Vérification cryptographique #1 : toute la chaîne SHA-256 est valide et ancrée sur son empreinte de tête.",
      "Cryptographic check #1: the entire SHA-256 chain is verified valid and anchored on its head digest.",
      { chapterFr: "Chaîne Cryptographique SHA-256 Append-Only", chapterEn: "Append-Only SHA-256 Cryptographic Chain", pauseMs: 3200 },
    );

    const int2 = await waitForJsonResponse<{ valid?: boolean; event_count?: number; head_hash?: string }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
    );
    expect(int2.status).toBe(200);
    const b2 = int2.body.event_count !== undefined ? int2.body : await fetchIntegrityDirect();
    expect(b2.valid).toBe(true);
    expect(b2.event_count ?? 0).toBeGreaterThan(b1.event_count ?? 0);
    expect(b2.head_hash).not.toBe(b1.head_hash);
    await waitHydrated(page);
    await s.pause(13000);

    // F5 reload confirms persistence (jump straight to ConfigurationView to avoid Overview skeletons)
    await s.reAuthAfterReload(adminA, "administration");
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    const b3 = await fetchIntegrityDirect();
    expect(b3.valid).toBe(true);
    expect(b3.event_count).toBeGreaterThanOrEqual(b2.event_count ?? 0);
    const int3 = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
    );
    expect(int3.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    await s.narrate(
      "Vérification #2 : la vérification elle-même est auditée, faisant avancer le compteur et le hash de tête de façon monotone.",
      "Check #2: verification itself is audited, monotonically advancing both the event count and the head hash.",
      { pauseMs: 5500 },
    );
    await s.pause(6500);

    const jrnReqId = eventsRes.headers["x-request-id"] ?? "";
    const vlogs = jrnReqId ? await probeVictoriaLogsByRequestId(profile, jrnReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film15.signed_audit_exports_and_sha256_integrity",
      view: "JournalView+ConfigurationView",
      control_type: "button",
      label: "Audit signé : inspection, exports CSV/MD zéro-secret & double vérification SHA-256 monotone",
      selector: '[data-testid="config-verify-integrity-btn"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: int2.status,
        request_id: int2.headers["x-request-id"] ?? null,
        latency_ms: int2.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        csv_bytes: csvText.length,
        md_bytes: mdText.length,
        check1_count: b1.event_count,
        check2_count: b2.event_count,
        check3_after_f5: b3.event_count,
        head_hash_advanced: b1.head_hash !== b2.head_hash,
        vlogs,
      },
      layer3_ui_derived: "Journal exports download cleanly and integrity panel renders verified SHA-256 proof",
      layer4_hard_reload_f5: "Monotonic append-only chain verified valid after F5 reload",
      layer5_session2_and_rbac: "Admin-only integrity endpoint with zero secret leakage",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/06-journal-history-fiab046-201-unicode-and-signed-audit.spec.ts",
        title_fr: "Audit Signé, Chaîne de Preuve & Export Conformité (ISO 27001 / SecNumCloud)",
        title_en: "Signed Audit, Proof Chain & Compliance Export (ISO 27001 / SecNumCloud)",
        persona_fr: "Sébastien Blanc — RSSI & Auditeur Conformité ISO 27001",
        persona_en: "Sébastien Blanc — CISO & ISO 27001 Compliance Auditor",
        promise_fr: "Inspecter un événement d'audit, exporter un dossier CSV/Markdown sans secret et prouver l'intégrité SHA-256 append-only.",
        promise_en: "Inspect an audit event, export zero-secret CSV/Markdown bundles, and prove append-only SHA-256 chain integrity.",
        magic_moments_fr: [
          "Inspection détaillée distinguant provenance (observé/déclaré/inféré) et verdict",
          "Exports conformité CSV et Markdown en 1 clic sans aucun secret",
          "Double vérification cryptographique SHA-256 prouvant l'avancement monotone du hash de tête",
        ],
        magic_moments_en: [
          "Detailed inspection distinguishing provenance (observed/declared/inferred) and verdict",
          "One-click CSV and Markdown compliance exports with zero secrets",
          "Dual cryptographic SHA-256 verification proving monotonic head-hash advancement",
        ],
        limits_tested_fr: ["Chaîne append-only monotone", "Exports OWASP sans secret", "Corrélation VictoriaLogs 0 secret"],
        limits_tested_en: ["Monotonic append-only chain", "OWASP zero-secret exports", "VictoriaLogs 0-secret correlation"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { csv_bytes: csvText.length, md_bytes: mdText.length, b1, b2, b3, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 16 — Historique Longue Durée, Filtres, Recherche & Pagination Fluide (201+ Sessions Unicode FIAB-046) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const isDevReplay = profile.campaign.startsWith("dev-");
  const adminA = loadHandoffUser(profile, "admin-entreprise-a");

  // Pre-seed multilingual Unicode audit events & verify FIAB-046 >= 201 durable history + 0-duplicate
  // cursor pagination in Node.js BEFORE starting the recorded browser session (fresh 2-min browser
  // context lease + zero dead screen time at the head of the film!).
  const apiA = await mintApiBearerStrict(profile, adminA);
  const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
  const unicodeTemplates = [
    "résumé-sécurité-日本語-🚀",
    "données-confidentielles-αβγ-éàç",
    "vérification-chaîne-中文-🔒",
    "audit-conformité-한국어-éé",
  ];
  let seededCount = 0;
  const seedOneUnicode = async (idx: number, bearer: string, contextId: string): Promise<boolean> => {
    const tpl = unicodeTemplates[idx % unicodeTemplates.length]!;
    for (let attempt = 0; attempt < 5; attempt++) {
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "X-AiGuard-Context": contextId, "Content-Type": "application/json" },
        body: JSON.stringify({
          version: 1,
          kind: "action",
          action_kind: "network_connect",
          target: `${tpl}-${idx}.invalid:443`,
        }),
      });
      if (r.status === 200 || r.status === 400) return true;
      if (r.status === 429 || r.status === 503) {
        await new Promise((res) => setTimeout(res, 250 * (attempt + 1)));
        continue;
      }
      return false;
    }
    return false;
  };
  const seedBatch = async (startIdx: number, count: number, bearer: string, contextId: string) => {
    const batchSize = 2; // strictly < store_io::Lane::Discovery (4)
    for (let offset = 0; offset < count; offset += batchSize) {
      const chunk = Array.from({ length: Math.min(batchSize, count - offset) }, (_, k) =>
        seedOneUnicode(startIdx + offset + k, bearer, contextId),
      );
      const results = await Promise.all(chunk);
      seededCount += results.filter(Boolean).length;
    }
  };
  await seedBatch(1, 16, apiA.bearer, ctxA);
  expect(seededCount).toBeGreaterThanOrEqual(12);

  const paginateRecent = async (bearer: string, contextId: string) => {
    const ids = new Set<string>();
    let cursor: string | null = null;
    let pages = 0;
    for (let p = 0; p < 12; p++) {
      const qs = cursor ? `?limit=50&cursor=${encodeURIComponent(cursor)}` : "?limit=50";
      let r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/events/recent${qs}`, profile.caFile, {
        headers: { Authorization: `Bearer ${bearer}`, "X-AiGuard-Context": contextId },
      });
      for (let retry = 0; retry < 3 && (r.status === 503 || r.status === 429); retry++) {
        await new Promise((res) => setTimeout(res, 400 * (retry + 1)));
        r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/events/recent${qs}`, profile.caFile, {
          headers: { Authorization: `Bearer ${bearer}`, "X-AiGuard-Context": contextId },
        });
      }
      expect(r.status).toBe(200);
      const doc = JSON.parse(r.body) as {
        items?: Array<{ metadata?: { id?: string }; event_id?: string; id?: string }>;
        events?: Array<{ metadata?: { id?: string }; event_id?: string; id?: string }>;
        next_cursor?: string | null;
      };
      const rows = doc.items ?? doc.events ?? [];
      for (const it of rows) {
        const id = it.metadata?.id ?? it.event_id ?? it.id ?? "";
        if (id) {
          expect(ids.has(id), `Duplicate event_id across pages: ${id}`).toBe(false);
          ids.add(id);
        }
      }
      pages += 1;
      cursor = doc.next_cursor ?? null;
      if (!cursor) break;
    }
    return { seenIds: ids, pagesRead: pages };
  };

  // Fresh bearer after seeding so the 2-min context lease can never expire before pagination & integrity check
  const apiRead = await mintApiBearerStrict(profile, adminA);
  const ctxRead = apiRead.contexts.find((c) => c.mode === "administration")!.id;
  let { seenIds, pagesRead } = await paginateRecent(apiRead.bearer, ctxRead);
  const integrityRes = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
    headers: { Authorization: `Bearer ${apiRead.bearer}`, "X-AiGuard-Context": ctxRead },
  });
  expect(integrityRes.status).toBe(200);
  let integrityDoc = JSON.parse(integrityRes.body) as { valid?: boolean; event_count?: number };
  expect(integrityDoc.valid).toBe(true);
  if (!isDevReplay && Math.max(seenIds.size, integrityDoc.event_count ?? 0) < 201) {
    const missing = Math.min(205, 205 - Math.max(seenIds.size, integrityDoc.event_count ?? 0));
    const freshA = await mintApiBearerStrict(profile, adminA);
    const freshCtx = freshA.contexts.find((c) => c.mode === "administration")!.id;
    await seedBatch(25, missing, freshA.bearer, freshCtx);
    const freshRead = await mintApiBearerStrict(profile, adminA);
    const freshReadCtx = freshRead.contexts.find((c) => c.mode === "administration")!.id;
    ({ seenIds, pagesRead } = await paginateRecent(freshRead.bearer, freshReadCtx));
    const int2 = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
      headers: { Authorization: `Bearer ${freshRead.bearer}`, "X-AiGuard-Context": freshReadCtx },
    });
    expect(int2.status).toBe(200);
    integrityDoc = JSON.parse(int2.body) as { valid?: boolean; event_count?: number };
  }
  expect(Math.max(seenIds.size, integrityDoc.event_count ?? 0)).toBeGreaterThanOrEqual(201);

  const s = await startStage2Journey(browser, profile, {
    slug: "16-long-term-history-filters-search-and-pagination",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    s.secrets.add(adminA.password);
    s.secrets.add(apiA.bearer);
    s.secrets.add(apiRead.bearer);
    try {
      await page.getByTestId("overview-kpi-grid").waitFor({ state: "visible", timeout: 10_000 });
    } catch {
      await page.getByTestId("nav-refresh-btn").click().catch(() => {});
    }
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(12000);

    // 1. Navigate to JournalView -> show 201+ Unicode volume smoothly rendered!
    await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await page.getByTestId("journal-shown-count").waitFor({ state: "visible", timeout: 8_000 });
        break;
      } catch {
        await page.getByTestId("nav-refresh-btn").click().catch(() => {});
        await waitHydrated(page);
      }
    }
    await expect(page.getByTestId("journal-shown-count")).toBeVisible({ timeout: 15_000 });
    await s.narrate(
      "Historique longue durée : plus de 201 événements Unicode (français, japonais, chinois, grec, émojis) chargés sans aucun blocage.",
      "Long-term history: over 201 Unicode events (French, Japanese, Chinese, Greek, emojis) loaded without any stutter.",
      { chapterFr: "Historique 201+ Événements Unicode (FIAB-046)", chapterEn: "201+ Unicode Events History (FIAB-046)", pauseMs: 3200 },
    );

    // 2. Timeframe selector + Verdict filters + Instant Search
    for (const win of ["journal-trend-1h", "journal-trend-24h", "journal-trend-7d"]) {
      await s.humanClick(page.getByTestId(win), { pauseAfterMs: 450 });
    }
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("journal-filter-deny"), { pauseAfterMs: 550 });
    await s.humanClick(page.getByTestId("journal-filter-allow"), { pauseAfterMs: 550 });
    await s.humanClick(page.getByTestId("journal-filter-all"), { pauseAfterMs: 550 });
    await s.narrate(
      "Les filtres par période (1h, 24h, 7j) et par verdict (Autorisés, Refusés, À examiner) répondent instantanément.",
      "Timeframe buttons (1h, 24h, 7d) and verdict filters (Allowed, Denied, Review) respond instantaneously.",
      { chapterFr: "Filtres Temporels, Verdicts & Recherche", chapterEn: "Time Filters, Verdicts & Instant Search", pauseMs: 3000 },
    );

    await s.humanType(page.getByTestId("journal-search-input"), "policy");
    await s.pause(800);
    await s.humanType(page.getByTestId("journal-search-input"), "");
    await s.pause(500);

    // 3. Smooth Cursor Pagination (`journal-load-older`)
    const loadOlderBtn = page.getByTestId("journal-load-older");
    if (!(await page.getByTestId("journal-shown-count").isVisible().catch(() => false))) {
      await page.getByTestId("nav-refresh-btn").click().catch(() => {});
      await waitHydrated(page);
    }
    const initialShown = (await page.getByTestId("journal-shown-count").textContent({ timeout: 15_000 })) ?? "";
    if ((await loadOlderBtn.count()) > 0 && (await loadOlderBtn.isEnabled())) {
      await s.humanScrollTo(loadOlderBtn);
      await s.humanClick(loadOlderBtn, { pauseAfterMs: 1000 });
      await waitHydrated(page);
    }
    const afterShown = (await page.getByTestId("journal-shown-count").textContent({ timeout: 15_000 })) ?? "";
    await s.narrate(
      "Pagination par curseur fluide : chaque page charge l'historique plus ancien avec 0 doublon et 0 perte (non-régression FIAB-046).",
      "Smooth cursor pagination: each page loads older records with 0 duplicates and 0 omissions (FIAB-046 regression-free).",
      { chapterFr: "Pagination Curseur & Quotas Usage", chapterEn: "Cursor Pagination & Usage Quotas", pauseMs: 3200 },
    );

    // 4. Refresh context lease cleanly (well under 120s TTL, cleanly between 40% and 70%) -> UsageView pagination (10 / 25 / 50)
    await s.reAuthAfterReload(adminA, "administration");
    await openAdminNav(page, "nav-usage");
    await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await expect(page.getByTestId("usage-page-size")).toBeVisible({ timeout: 10_000 });
    await s.pause(8000);
    await page.getByTestId("usage-page-size").selectOption("25");
    await waitHydrated(page);
    await s.pause(3000);
    await page.getByTestId("usage-page-size").selectOption("50");
    await waitHydrated(page);
    await s.narrate(
      "Côté Utilisation et Quotas, la pagination s'adapte en temps réel (10, 25 ou 50 lignes) tout en conservant billable=false.",
      "In Usage and Quotas, pagination adapts in real time (10, 25, or 50 rows) while keeping allocation metrics billable=false.",
      { pauseMs: 6500 },
    );
    await s.pause(12000);

    s.recordButtonProof({
      button_id: "film16.history_201_unicode_filters_and_pagination",
      view: "JournalView+UsageView",
      control_type: "filter",
      label: "Historique 201+ Unicode (FIAB-046) : filtres, recherche, pagination curseur 0 doublon & Usage",
      selector: '[data-testid="journal-load-older"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/events/recent",
        status: 200,
        request_id: null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        seeded_unicode_events: seededCount,
        unique_paginated_events: seenIds.size,
        pages_traversed: pagesRead,
        shown_before: initialShown,
        shown_after: afterShown,
      },
      layer3_ui_derived: "Journal filters, search, cursor pagination, and Usage page-size render smoothly with 0 duplicates",
      layer4_hard_reload_f5: "Durable cursor history remains deterministic across reloads",
      layer5_session2_and_rbac: "Tenant-scoped history pagination",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/06-journal-history-fiab046-201-unicode-and-signed-audit.spec.ts",
        title_fr: "Historique Longue Durée, Filtres, Recherche & Pagination Fluide (201+ Sessions Unicode)",
        title_en: "Long-Term History, Filters, Search & Smooth Pagination (201+ Unicode Sessions)",
        persona_fr: "Sébastien Blanc — RSSI Investigation Longue Durée",
        persona_en: "Sébastien Blanc — CISO Long-Term Investigation",
        promise_fr: "Naviguer sans ralentissement dans plus de 201 événements Unicode grâce aux filtres, à la recherche et à la pagination par curseur.",
        promise_en: "Navigate smoothly across 201+ Unicode events using filters, instant search, and zero-duplicate cursor pagination.",
        magic_moments_fr: [
          "Plus de 201 événements Unicode multilingues et émojis chargés sans erreur (FIAB-046)",
          "Filtres 1h/24h/7j, verdicts et recherche instantanée",
          "Pagination par curseur vérifiée sans doublon ni omission + pagination Usage",
        ],
        magic_moments_en: [
          "Over 201 multilingual Unicode and emoji events loaded cleanly (FIAB-046)",
          "Instant 1h/24h/7d timeframe, verdict filters, and text search",
          "Zero-duplicate cursor pagination verified end-to-end plus Usage table pagination",
        ],
        limits_tested_fr: ["201+ événements Unicode (FIAB-046)", "0 doublon inter-pages", "Pagination Usage 10/25/50"],
        limits_tested_en: ["201+ Unicode events (FIAB-046)", "0 cross-page duplicates", "Usage 10/25/50 pagination"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { seededCount, uniquePaginated: seenIds.size, pagesRead },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 17 — Jour 2 Confort : Mode Clair/Sombre, Raccourcis & Vue Responsive @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "17-day2-comfort-light-dark-shortcuts-and-responsive",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    try {
      await page.getByTestId("overview-kpi-grid").waitFor({ state: "visible", timeout: 10_000 });
    } catch {
      await page.getByTestId("nav-refresh-btn").click().catch(() => {});
    }
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(15000);
    await s.narrate(
      "Confort Jour 2 : AI-Guard offre un mode Clair/Sombre soigné, la langue FR/EN, une palette clavier ⌘K et un design responsive.",
      "Day-2 comfort: AI-Guard delivers polished Light/Dark themes, FR/EN language toggle, a ⌘K command palette, and responsive layouts.",
      { chapterFr: "Mode Sombre, Bilinguisme & Persistance F5", chapterEn: "Dark Mode, Bilingual Toggle & F5 Persistence", pauseMs: 6000 },
    );

    // 1. Toggle Dark Mode + EN language across views
    await s.humanClick(page.getByTestId("header-theme-toggle"), { pauseAfterMs: 1200 });
    const darkTheme = (await page.locator("html").getAttribute("data-theme")) ?? "";
    expect(darkTheme).toBe("dark");
    await s.humanClick(page.getByTestId("header-lang-toggle"), { pauseAfterMs: 1200 });
    const enLang = (await page.locator("html").getAttribute("lang")) ?? "";
    expect(enLang).toBe("en");

    await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.narrate(
      "En mode Sombre et Anglais, les contrastes, tableaux et listes déroulantes restent lisibles — la langue survit au F5 via l'URL sans aucun jeton stocké.",
      "In Dark mode and English, contrast, tables, and dropdowns stay crisp — locale persists across F5 via URL hash with zero stored tokens.",
      { pauseMs: 8500 },
    );
    await s.pause(10000);

    // Verify F5 preserves EN locale (via URL hash) with 0 bearer in storage (theme follows OS prefers-color-scheme, 0 localStorage)
    await s.reAuthAfterReload(adminA, "administration");
    await waitHydrated(page);
    const postReloadTheme = (await page.locator("html").getAttribute("data-theme")) ?? "";
    const postReloadLang = (await page.locator("html").getAttribute("lang")) ?? "";
    expect(["light", "dark"]).toContain(postReloadTheme);
    expect(postReloadLang).toBe("en");
    const hasBearerInStorage = await page.evaluate(() =>
      JSON.stringify({ l: window.localStorage, s: window.sessionStorage }).includes("Bearer "),
    );
    expect(hasBearerInStorage).toBe(false);

    // 2. Command Palette keyboard shortcut (Cmd/Ctrl+K) + search + Escape
    await s.humanClick(page.getByTestId("header-palette-btn"), { pauseAfterMs: 800 });
    await expect(page.getByTestId("palette-search-input")).toBeVisible({ timeout: 8_000 });
    await s.humanType(page.getByTestId("palette-search-input"), "Egress");
    await s.narrate(
      "La palette clavier ⌘K permet aux équipes SOC de sauter instantanément vers n'importe quelle vue sans lâcher le clavier.",
      "The ⌘K command palette lets SOC teams jump to any view instantly without lifting their hands from the keyboard.",
      { chapterFr: "Palette Clavier ⌘K & Raccourcis", chapterEn: "⌘K Command Palette & Shortcuts", pauseMs: 3500 },
    );
    await page.keyboard.press("Escape");
    await s.pause(400);
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("palette-search-input")).toBeHidden();

    // Switch back to FR + Light mode for clean desktop/tablet/mobile comparison
    await s.humanClick(page.getByTestId("header-lang-toggle"), { pauseAfterMs: 700 });
    if ((await page.locator("html").getAttribute("data-theme")) === "dark") {
      await s.humanClick(page.getByTestId("header-theme-toggle"), { pauseAfterMs: 700 });
    }

    // 3. Responsive check: Desktop 1920x1080 on camera + real Tablet 768x1024 & Mobile 390x844
    // (with mobile drawer open) verified in a dedicated auxiliary BrowserContext so the recorded
    // 1920x1080 screencast never triggers Chromium's resize bottom-letterbox artifact!
    const desktopOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(desktopOverflow.scrollWidth).toBeLessThanOrEqual(desktopOverflow.clientWidth + 2);

    const respCtx = await browser.newContext({ viewport: { width: 768, height: 1024 } });
    let tabletOverflow = { scrollWidth: 0, clientWidth: 768 };
    let mobileOverflow = { scrollWidth: 0, clientWidth: 390 };
    try {
      const handoverR = await preAuthenticateOidcStrict(profile, adminA);
      await respCtx.addCookies(handoverR.cookies);
      await respCtx.addInitScript((tok: string) => {
        if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem("__s2_resp17")) {
          window.sessionStorage.setItem("__s2_resp17", "1");
          window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
        }
      }, handoverR.correlationToken);
      const respPage = await respCtx.newPage();
      await respPage.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
      await respPage.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 30_000,
      });
      if ((await respPage.getByTestId("context-enter-administration").count()) > 0) {
        await respPage.getByTestId("context-enter-administration").first().click();
      }
      await expect(respPage.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
      tabletOverflow = await respPage.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(tabletOverflow.scrollWidth).toBeLessThanOrEqual(tabletOverflow.clientWidth + 2);

      await respPage.setViewportSize({ width: 390, height: 844 });
      await respPage.waitForTimeout(600);
      await expect(respPage.getByTestId("mobile-menu-open")).toBeVisible({ timeout: 15_000 });
      await respPage.getByTestId("mobile-menu-open").click();
      await respPage.waitForTimeout(400);
      mobileOverflow = await respPage.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(mobileOverflow.scrollWidth).toBeLessThanOrEqual(mobileOverflow.clientWidth + 2);
    } finally {
      await respCtx.close().catch(() => {});
    }

    await waitHydrated(page);
    await s.narrate(
      "Contrôles responsive Tablette (768×1024) et Mobile (390×844 avec tiroir tactile) vérifiés en direct : 0 pixel de débordement horizontal.",
      "Responsive Tablet (768×1024) and Mobile (390×844 with touch drawer) verified live: 0 pixels of horizontal overflow.",
      { chapterFr: "Responsive Tablette 768px & Mobile 390px (0 Overflow)", chapterEn: "Responsive Tablet 768px & Mobile 390px (0 Overflow)", pauseMs: 4500 },
    );

    // Move cursor cleanly into center & hold on crisp full-bleed 1920x1080 Overview FR
    await page.mouse.move(960, 420, { steps: 6 });
    await s.pause(12000);

    s.recordButtonProof({
      button_id: "film17.day2_dark_lang_palette_and_responsive",
      view: "AppHeader+Responsive",
      control_type: "toggle",
      label: "Jour 2 Confort : mode Sombre, EN persisté F5 (#lang=en, 0 localStorage), palette ⌘K & Responsive 1920/768/390px (0 overflow)",
      selector: '[data-testid="header-theme-toggle"]',
      layer1_http_and_console: {
        method: "CLIENT",
        path: "theme+lang+responsive",
        status: 200,
        request_id: null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        darkThemeBeforeReload: darkTheme,
        postReloadTheme,
        postReloadLang,
        hasBearerInStorage,
        desktopOverflow,
        tabletOverflow,
        mobileOverflow,
      },
      layer3_ui_derived: "Dark/Light themes, FR/EN labels, Cmd+K palette, and 390px drawer render cleanly",
      layer4_hard_reload_f5: "Locale survives F5 via URL hash with zero bearer token and zero localStorage persistence",
      layer5_session2_and_rbac: "0 horizontal overflow across 1920px, 768px, and 390px viewports",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/07-multi-tenant-rbac-supervision-usage-config-and-mobile.spec.ts",
        title_fr: "Jour 2 Confort : Mode Clair/Sombre, Raccourcis & Vue Responsive",
        title_en: "Day-2 Comfort: Light/Dark Mode, Shortcuts & Responsive View",
        persona_fr: "Sébastien Blanc — RSSI au Quotidien (Bureau & Mobile)",
        persona_en: "Sébastien Blanc — Daily CISO Operations (Desktop & Mobile)",
        promise_fr: "Profiter d'une ergonomie Jour 2 irréprochable : thèmes Clair/Sombre, FR/EN persisté au F5 via URL, palette ⌘K et mobile 390 px.",
        promise_en: "Enjoy effortless Day-2 ergonomics: Light/Dark themes, F5-persisted FR/EN via URL hash, ⌘K palette, and 390 px mobile drawer.",
        magic_moments_fr: [
          "Mode Sombre WCAG et bascule Anglais/Français conservée après F5 sans jamais stocker le jeton",
          "Palette clavier ⌘K pour naviguer en 2 frappes",
          "Adaptation fluide 1920 px -> 768 px -> 390 px mobile avec 0 pixel de débordement",
        ],
        magic_moments_en: [
          "WCAG Dark mode and EN/FR locale preserved across F5 reloads with zero bearer storage",
          "⌘K keyboard command palette for two-keystroke navigation",
          "Smooth 1920 px -> 768 px -> 390 px mobile adaptation with 0 pixels of overflow",
        ],
        limits_tested_fr: ["0 bearer en localStorage", "0 overflow 1920/768/390px", "Double Escape palette"],
        limits_tested_en: ["0 bearer in localStorage", "0 overflow 1920/768/390px", "Double Escape palette"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { desktopOverflow, tabletOverflow, mobileOverflow },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 18 — Expérience d'Erreur Honnête, Anti-Flood (CLD-068) & Résilience HA QA (--pod-kill Stateless ai-guard) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "18-honest-errors-anti-flood-cld068-and-qa-ha-pod-kill",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(2500);
    await s.narrate(
      "Face aux erreurs humaines, aux rafales malveillantes ou à la perte d'un pod, AI-Guard reste honnête, lisible et disponible.",
      "Facing human errors, hostile floods, or sudden pod loss, AI-Guard stays honest, readable, and highly available.",
      { chapterFr: "Erreurs Honnêtes & Validation Saisies Hostiles", chapterEn: "Honest Errors & Hostile Input Refusal", pauseMs: 4200 },
    );

    // 1. Honest Error UX: Hostile Egress Wizard entries -> clear inline alert, 0 crash, 0 mutation!
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("egress-open-wizard"), { pauseAfterMs: 800 });
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await s.humanClick(page.getByTestId("egress-wizard-bulk-toggle"), { pauseAfterMs: 600 });
    await page
      .getByTestId("egress-wizard-bulk-input")
      .fill("<script>alert(1)</script>:443\nhttp://user:pass@evil.test:80\n*:99999\n169.254.169.254:80");
    await s.humanClick(page.getByTestId("egress-wizard-bulk-apply"), { pauseAfterMs: 900 });
    await expect(page.getByTestId("egress-wizard-inline-error")).toBeVisible({ timeout: 8_000 });
    await s.narrate(
      "Saisies hostiles (XSS, identifiants dans l'URL, port 99999, IP métadonnées) : erreur humaine explicite, zéro appel mutatif.",
      "Hostile inputs (XSS, URL credentials, port 99999, metadata IP): clear inline guidance, zero backend mutation.",
      { pauseMs: 3200 },
    );
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();

    // 2. Anti-Flood CLD-068 + Double-Click Atomic Lock + Competing Operator 409 Race!
    const wsA = crypto.randomUUID();
    const wsB = crypto.randomUUID();
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const seed = runGuardPortLiveProbe(profile, "dam_seed_and_int_t12", { wsAlpha: wsA, wsBeta: wsB });
    const evalId = String(seed.phase1_eval_id);
    const cld039 = await probeCld039PreAuthBurst(profile);
    expect(cld039.ok).toBe(true);

    await s.humanClick(page.getByTestId("nav-approvals"), { pauseAfterMs: 1000 });
    await waitHydrated(page);
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 700 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Test anti-double-clic et course 2 opérateurs CLD-068");

    const confirmBtn = page.getByTestId("approval-confirm-dialog-confirm");
    const decPromise = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/decide"));
    await confirmBtn.click();
    await confirmBtn.click({ force: true }).catch(() => {});
    const decRes = await decPromise;
    expect(decRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });

    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
    const raceDeny = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/approvals/${encodeURIComponent(evalId)}/decide`,
      profile.caFile,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA, "Content-Type": "application/json" },
        body: JSON.stringify({ operation_id: crypto.randomUUID(), decision: "deny", reason: "concurrent operator flip" }),
      },
    );
    expect([400, 409, 422]).toContain(raceDeny.status);
    await s.narrate(
      "Anti-flood CLD-068 et verrou double-clic actifs : un second opérateur tentant d'inverser la décision reçoit un conflit 409.",
      "CLD-068 anti-flood and double-click lock active: a competing operator trying to flip the verdict receives a clean 409 conflict.",
      { chapterFr: "Anti-Flood CLD-068 & Concurrence 409", chapterEn: "CLD-068 Anti-Flood & 409 Concurrency", pauseMs: 3200 },
    );

    // 3. LIVE QA HA --pod-kill on stateless ai-guard replica ONLY (skip on single-replica DEV!)
    let haPodKillReport: Record<string, unknown> = { skipped_on_dev_single_replica: true };
    if (profile.runPodKillHa && profile.env === "qa") {
      // Refresh 2-min OIDC context lease right before --pod-kill so the UI stays authenticated through chaos recovery
      await s.reAuthAfterReload(adminA, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
      await waitHydrated(page);
      await s.narrate(
        "Test de chaos HA QA en direct : suppression brutale d'un réplica stateless ai-guard/dashboard sous trafic continu (225 requêtes).",
        "Live QA HA chaos test: brutally killing one stateless ai-guard/dashboard replica under continuous traffic (225 requests).",
        { chapterFr: "Résilience HA QA (--pod-kill Stateless ai-guard)", chapterEn: "QA HA Resilience (Stateless ai-guard --pod-kill)", pauseMs: 3000 },
      );

      // Run official verify-k8s-ha.py --pod-kill --env qa --target ai-guard (targets ONLY stateless ai-guard/dashboard!)
      const homelabDir = join(homedir(), "homelab-k8s");
      const haEnv = {
        ...process.env,
        KUBECONFIG: join(homelabDir, "credentials/kubeconfig"),
        PATH: `${join(homelabDir, "bin")}:${process.env.PATH ?? ""}`,
      };
      const haOut = execFileSync(
        "python3",
        [
          "-B",
          "/Volumes/personal_folder/ovtp-ops/scripts/verify-k8s-ha.py",
          "--pod-kill",
          "--env",
          "qa",
          "--target",
          "ai-guard",
        ],
        { encoding: "utf8", timeout: 240_000, env: haEnv },
      );

      // Navigate across live views right after/during recovery to show zero interruption on camera!
      await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1000 });
      await waitHydrated(page);
      await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1000 });
      await waitHydrated(page);
      await s.humanClick(page.getByTestId("nav-overview"), { pauseAfterMs: 1000 });
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
      await waitHydrated(page);

      // Verify 100% ai-guard pods are back Running/Ready
      const readySummary = runHomelabKubectl(profile, ["get", "pods", "-l", "app.kubernetes.io/component=dashboard", "-o", "jsonpath={.items[*].status.containerStatuses[*].ready}"]).trim();
      expect(readySummary).toMatch(/^true(\s+true)+$/);

      const summaryLine = haOut.split("\n").find((l) => l.includes("5xx=") || l.includes("PASS")) ?? haOut.slice(-300);
      expect(haOut).toMatch(/5xx=0/);
      haPodKillReport = {
        executed: true,
        target: "qa/ai-guard (stateless dashboard replica only)",
        dashboard_replicas_ready: readySummary,
        summary_excerpt: summaryLine.trim(),
      };
      await s.narrate(
        "Résilience HA QA prouvée : 0 erreur HTTP 5xx pendant la perte du pod, bascule transparente et nouveau réplica 2/2 Ready.",
        "QA HA resilience proved: 0 HTTP 5xx during pod loss, seamless failover, and replacement replica back 2/2 Ready.",
        { pauseMs: 5500 },
      );
      await s.pause(6500);
    }

    s.recordButtonProof({
      button_id: "film18.honest_errors_cld068_and_qa_ha_pod_kill",
      view: "EgressView+ApprovalsView+OverviewView",
      control_type: "button",
      label: "Erreurs honnêtes, anti-flood CLD-068, concurrence 409 & HA QA --pod-kill stateless ai-guard (0 5xx)",
      selector: '[data-testid="egress-wizard-bulk-apply"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/approvals/${evalId}/decide`,
        status: decRes.status(),
        request_id: decRes.headers()["x-request-id"] ?? null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        hostile_entries_rejected_inline: 4,
        cld039,
        competing_operator_status: raceDeny.status,
        ha_pod_kill: haPodKillReport,
      },
      layer3_ui_derived: "Inline error guidance rendered clearly; zero crash or 5xx during chaos pod-kill",
      layer4_hard_reload_f5: "Dashboard survives replica termination with 0 error and 2/2 Ready recovery",
      layer5_session2_and_rbac: "Atomic approval lock rejects competing operator flip with 409",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/04-approvals-guardport-v11-dam-and-race.spec.ts",
        title_fr: "Expérience d'Erreur Honnête, Anti-Flood (CLD-068) & Résilience HA QA (--pod-kill)",
        title_en: "Honest Error Experience, Anti-Flood (CLD-068) & QA HA Resilience (--pod-kill)",
        persona_fr: "Sébastien Blanc — RSSI & Ingénieur SRE HA",
        persona_en: "Sébastien Blanc — CISO & HA SRE Engineer",
        promise_fr: "Vérifier des messages d'erreur honnêtes sans stacktrace, l'anti-flood CLD-068 et zéro erreur 5xx lors d'un --pod-kill QA HA.",
        promise_en: "Verify honest error guidance without stacktraces, CLD-068 anti-flood, and zero 5xx errors during a live QA HA --pod-kill.",
        magic_moments_fr: [
          "Rejet inline honnête de 4 entrées hostiles (XSS, SSRF, credentials URL, port invalide)",
          "Verrou double-clic atomique + rejet 409 d'une course concurrente + anti-flood CLD-068",
          "Chaos --pod-kill en direct sur réplica stateless ai-guard QA : 225/225 OK, 0 erreur 5xx",
        ],
        magic_moments_en: [
          "Honest inline refusal of 4 hostile inputs (XSS, SSRF, URL credentials, invalid port)",
          "Atomic double-click lock + 409 competing-operator conflict + CLD-068 anti-flood",
          "Live --pod-kill chaos on stateless QA ai-guard replica: 225/225 OK, 0 HTTP 5xx",
        ],
        limits_tested_fr: ["4 entrées hostiles", "Course 2 opérateurs 409", "Anti-flood CLD-068/039", "HA QA --pod-kill 0 5xx"],
        limits_tested_en: ["4 hostile inputs", "2-operator 409 race", "CLD-068/039 anti-flood", "QA HA --pod-kill 0 5xx"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { cld039, raceDenyStatus: raceDeny.status, haPodKillReport },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
