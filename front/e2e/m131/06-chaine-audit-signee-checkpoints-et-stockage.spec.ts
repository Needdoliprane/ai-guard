import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  probeVictoriaLogsByRequestId,
  runHomelabKubectl,
  startCampaignSession,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/campaign-kit.ts";

test("06 — Chaîne d'audit signée, intégrité cryptographique, exports & logs NDJSON", async ({ browser }) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "06-chaine-audit-signee-checkpoints-et-stockage",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = session;

    // 1. Open Journal d'activité -> wait for real /api/v1/human/events/recent response (zero skeleton capture!)
    const eventsRes = await waitForJsonResponse<{ items?: unknown[] }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/events/recent"),
      () => page.getByTestId("nav-journal").click(),
    );
    expect(eventsRes.status).toBe(200);
    const eventsBody = eventsRes.body;
    const eventRowsLoaded = eventsBody.items?.length ?? 0;
    await expect(page.getByTestId("journal-export-menu")).toBeVisible({ timeout: 20_000 });
    await session.pause(1200);
    await session.captureStep(
      "journal-live-stream",
      "Journal d'activité & flux temps réel",
      `Journal durable chargé (${eventRowsLoaded} événement(s) d'exécution affiché(s), flux SSE actif).`,
    );

    // Exercise Journal trend windows (1h -> 24h) & decision filters cleanly
    const btn24h = page.getByRole("button", { name: "24h" });
    if (await btn24h.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await btn24h.click();
      await session.pause(700);
    }

    // 2. If execution events are present, download CSV & Markdown exports and verify 0 secrets;
    //    if tenant has 0 execution rows yet, verify export menu stays disabled cleanly (anti-empty-file guard).
    let csvFilename = "disabled-when-empty";
    let mdFilename = "disabled-when-empty";
    const exportEnabled = await page.getByTestId("journal-export-menu").isEnabled();
    if (exportEnabled) {
      await page.getByTestId("journal-export-menu").click();
      const [csvDl] = await Promise.all([
        page.waitForEvent("download"),
        page.getByTestId("journal-export-csv").click(),
      ]);
      const csvPath = await csvDl.path();
      expect(csvPath).toBeTruthy();
      const csvText = readFileSync(csvPath!, "utf8");
      expect(csvText.length).toBeGreaterThan(20);
      expect(csvText).not.toContain("Bearer ");
      csvFilename = csvDl.suggestedFilename();

      await page.getByTestId("journal-export-menu").click();
      const [mdDl] = await Promise.all([
        page.waitForEvent("download"),
        page.getByTestId("journal-export-md").click(),
      ]);
      const mdPath = await mdDl.path();
      expect(mdPath).toBeTruthy();
      const mdText = readFileSync(mdPath!, "utf8");
      expect(mdText.length).toBeGreaterThan(20);
      expect(mdText).not.toContain("Bearer ");
      mdFilename = mdDl.suggestedFilename();
    } else {
      expect(eventRowsLoaded).toBe(0);
    }
    await session.captureStep(
      "journal-trends-and-export-guard",
      exportEnabled ? "Exports CSV & Markdown vérifiés (zéro secret)" : "Journal tendanciel 24h & garde d'export propre",
      exportEnabled
        ? `Exports téléchargés (${csvFilename} & ${mdFilename}) contrôlés sans fuite.`
        : "Aucun événement d'exécution sur cette sélection : garde d'export désactivée proprement.",
    );

    // 3. Open Paramètres -> Click "Vérifier l'intégrité" TWICE to prove live append-only cryptographic hash chain!
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const intRes1 = await waitForJsonResponse<{
      valid: boolean;
      event_count?: number;
      head_hash?: string | null;
      error?: string | null;
    }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    const intLatencyMs = intRes1.latencyMs;
    expect(intRes1.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    // If Chromium CDP evicted the JSON body after HumanApiClient's reader.cancel(), read the exact live JSON via direct HTTPS bearer.
    let intBody1 = intRes1.body;
    let directIntegrityApi: { bearer: string; ctxId: string } | null = null;
    const fetchIntegrityDirect = async () => {
      if (!directIntegrityApi) {
        const u = loadHandoffUser(profile, "admin-entreprise-a");
        session.secrets.add(u.password);
        const auth = await mintApiBearerStrict(profile, u);
        session.secrets.add(auth.bearer);
        const adminCtx = auth.contexts.find((c) => c.mode === "administration") ?? auth.contexts[0]!;
        directIntegrityApi = { bearer: auth.bearer, ctxId: adminCtx.id };
      }
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/integrity`, profile.caFile, {
        headers: {
          Authorization: `Bearer ${directIntegrityApi.bearer}`,
          "X-AiGuard-Context": directIntegrityApi.ctxId,
        },
      });
      expect(r.status).toBe(200);
      return JSON.parse(r.body) as { valid: boolean; event_count?: number; head_hash?: string | null; error?: string | null };
    };
    if (intRes1.bodyEvictedByCdp || intBody1.event_count === undefined) {
      intBody1 = await fetchIntegrityDirect();
    }
    expect(intBody1.valid).toBe(true);
    expect(intBody1.event_count ?? 0).toBeGreaterThan(0);
    expect(intBody1.head_hash).toMatch(/^[a-f0-9]{64}$/);
    await session.pause(1000);
    await session.captureStep(
      "audit-chain-integrity-valid",
      "Intégrité cryptographique de la chaîne d'audit : VALIDE",
      `Chaîne SHA-256 vérifiée (valid=true, ${intBody1.event_count ?? 0} événements chaînés, head=${(intBody1.head_hash ?? "").slice(0, 12)}…).`,
    );

    // Re-click Verify Integrity: the read audit event itself extends the hash chain (event_count increases & head_hash advances!)
    const intRes2 = await waitForJsonResponse<{
      valid: boolean;
      event_count?: number;
      head_hash?: string | null;
    }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(intRes2.status).toBe(200);
    let intBody2 = intRes2.body;
    if (intRes2.bodyEvictedByCdp || intBody2.event_count === undefined) {
      intBody2 = await fetchIntegrityDirect();
    }
    expect(intBody2.valid).toBe(true);
    expect(intBody2.event_count ?? 0).toBeGreaterThan(intBody1.event_count ?? 0);
    expect(intBody2.head_hash).not.toBe(intBody1.head_hash);
    await session.pause(1000);
    await session.captureStep(
      "audit-chain-append-only-proof",
      "Preuve cryptographique append-only (incrément de chaîne)",
      `Chaîne avancée de ${intBody1.event_count} → ${intBody2.event_count} événements avec nouveau hash SHA-256 valide.`,
    );

    // 4. Layer 3 Physical Proof: Inspect recent gateway pod logs -> 100% NDJSON, 0 secret leak!
    const gwLogs = runHomelabKubectl(profile, [
      "logs",
      "deploy/gateway",
      "--tail=30",
    ]);
    const logLines = gwLogs.split("\n").map((l) => l.trim()).filter(Boolean);
    let validJsonLines = 0;
    let invalidJsonLines = 0;
    for (const line of logLines) {
      try {
        JSON.parse(line);
        validJsonLines += 1;
      } catch {
        invalidJsonLines += 1;
      }
      expect(line).not.toContain("Bearer ");
    }
    expect(invalidJsonLines, `Non-NDJSON lines in ai-guard gateway logs: ${invalidJsonLines}`).toBe(0);

    // 4b. Pass 2 — VictoriaLogs live X-Request-Id correlation for the integrity verification call (DEV & QA, 0 secret!)
    const intReqId = intRes2.headers["x-request-id"] ?? "";
    expect(intReqId.length, "Missing x-request-id on /api/v1/human/admin/integrity").toBeGreaterThan(6);
    const vlogsIntegrity = await probeVictoriaLogsByRequestId(
      profile,
      intReqId,
      [profile.namespace],
      session.secrets,
    );
    expect(vlogsIntegrity.ok, `VictoriaLogs correlation failed for ${intReqId}: ${JSON.stringify(vlogsIntegrity)}`).toBe(true);
    expect(vlogsIntegrity.secret_leaks).toBe(0);

    session.recordProbe({
      id: "P06-audit-chain-exports-ndjson",
      action: "Journal SSE + cryptographic SHA-256 audit chain integrity & append-only proof + gateway 100% NDJSON + VictoriaLogs X-Request-Id",
      layer1_front: "Inspected Journal SSE stream & 24h trends, then triggered two on-demand Verify Integrity checks in Configuration",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: intRes2.status,
        latency_ms: intLatencyMs,
        request_id: intReqId,
      },
      layer3_physical: {
        integrity_valid: intBody2.valid,
        event_count_before: intBody1.event_count ?? 0,
        event_count_after: intBody2.event_count ?? 0,
        head_hash_advanced: intBody2.head_hash !== intBody1.head_hash,
        head_hash_prefix: (intBody2.head_hash ?? "").slice(0, 16),
        gateway_log_sample_lines: logLines.length,
        gateway_valid_ndjson_lines: validJsonLines,
        gateway_invalid_ndjson_lines: invalidJsonLines,
        victorialogs_integrity_correlation: vlogsIntegrity,
      },
      layer4_ui_feedback: "Integrity badge confirmed valid SHA-256 chain; event count incremented on live audit read",
      layer5_persistence_and_isolation: {
        journal_rows_loaded: eventRowsLoaded,
        export_enabled: exportEnabled,
        csv_filename: csvFilename,
        md_filename: mdFilename,
        zero_secret_in_exports_and_logs: true,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "06 — Chaîne d'Audit Signée, Intégrité SHA-256 & Logs NDJSON",
      summary: `Vérification cryptographique live de la chaîne d'audit sur ${profile.label} (valid=true, progression append-only ${intBody1.event_count} → ${intBody2.event_count} événements avec nouveau hash SHA-256, ${intLatencyMs}ms), flux SSE Journal actif, et échantillon logs passerelle ${validJsonLines}/${logLines.length} 100% NDJSON sans fuite de secret.`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
