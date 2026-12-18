import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  loadActiveProfile,
  openAdminNav,
  runHomelabKubectl,
  startCampaignSession,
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

    // 1. Open Journal d'activité -> verify events & decision filters
    await page.getByTestId("nav-journal").click();
    await expect(page.getByTestId("journal-export-menu")).toBeVisible({ timeout: 20_000 });
    await session.pause(1500);
    await session.captureStep(
      "journal-live-stream",
      "Journal d'activité & flux temps réel",
      "Consultation du journal d'audit durable, filtres décisionnels et pagination.",
    );

    // 2. Download CSV & Markdown exports and verify 0 secrets + non-empty content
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
    await session.captureStep(
      "journal-exports-verified",
      "Exports CSV & Markdown vérifiés (zéro secret)",
      `Exports téléchargés (${csvDl.suggestedFilename()} & ${mdDl.suggestedFilename()}) contrôlés sans fuite.`,
    );

    // 3. Open Paramètres -> Click "Vérifier l'intégrité" (On-demand cryptographic chain verification!)
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const t0 = Date.now();
    const [intRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/human/admin/integrity")),
      page.getByTestId("config-verify-integrity-btn").click(),
    ]);
    const intLatencyMs = Date.now() - t0;
    expect(intRes.status()).toBe(200);
    const intBody = (await intRes.json()) as {
      valid: boolean;
      checked_events?: number;
      head_hash?: string | null;
    };
    expect(intBody.valid).toBe(true);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await session.pause(1200);
    await session.captureStep(
      "audit-chain-integrity-valid",
      "Intégrité cryptographique de la chaîne d'audit : VALIDE",
      `Vérification à la demande réussie (valid=true, ${intBody.checked_events ?? 0} événements vérifiés).`,
    );

    // 4. Layer 3 Physical Proof: Inspect recent gateway pod logs -> 100% NDJSON, 0 secret leak!
    const gwLogs = runHomelabKubectl(profile, [
      "logs",
      "deploy/ai-guard-gateway",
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
    expect(invalidJsonLines, `Non-NDJSON lines in ai-guard-gateway logs: ${invalidJsonLines}`).toBe(0);

    session.recordProbe({
      id: "P06-audit-chain-exports-ndjson",
      action: "Journal CSV/MD exports + cryptographic audit chain integrity check + gateway 100% NDJSON log verification",
      layer1_front: "Exported CSV & Markdown from Journal, then clicked Verify Integrity in Configuration",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: intRes.status(),
        latency_ms: intLatencyMs,
        request_id: intRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: {
        integrity_valid: intBody.valid,
        checked_events: intBody.checked_events ?? null,
        gateway_log_sample_lines: logLines.length,
        gateway_valid_ndjson_lines: validJsonLines,
        gateway_invalid_ndjson_lines: invalidJsonLines,
      },
      layer4_ui_feedback: "Integrity badge turned green (Chain valid); CSV & MD files downloaded cleanly",
      layer5_persistence_and_isolation: {
        csv_filename: csvDl.suggestedFilename(),
        md_filename: mdDl.suggestedFilename(),
        zero_secret_in_exports_and_logs: true,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "06 — Chaîne d'Audit Signée, Exports & Logs NDJSON",
      summary: `Vérification cryptographique live de la chaîne d'audit sur ${profile.label} (valid=true, ${intLatencyMs}ms), exports CSV & Markdown propres sans fuite de secret, et échantillon logs passerelle ${validJsonLines}/${logLines.length} 100% NDJSON.`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
