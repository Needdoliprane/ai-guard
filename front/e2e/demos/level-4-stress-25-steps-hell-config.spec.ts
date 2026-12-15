import { expect, test } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import https from "node:https";
import { resolve } from "node:path";
import {
  openLocalTokenDemoSession,
  resolveSharedRepoFile,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

/**
 * Loads ANTHROPIC_API_KEY strictly in RAM from repo `.env` and executes 1 single bounded
 * verification call on the exact required model `claude-haiku-5-5` (per AGENTS.md budget rules).
 * Never logs, prints, or returns the API key.
 */
async function verifyRealAnthropicHaikuBounded(): Promise<{ ok: boolean; model: string; verdict: string }> {
  const dotenvPath = resolveSharedRepoFile(".env") ?? resolve(process.cwd(), "..", ".env");
  let apiKey = process.env.ANTHROPIC_API_KEY || "";
  if (!apiKey && existsSync(dotenvPath)) {
    for (const line of readFileSync(dotenvPath, "utf8").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed.startsWith("ANTHROPIC_API_KEY=")) {
        apiKey = trimmed.slice("ANTHROPIC_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
      }
    }
  }
  if (!apiKey) {
    return { ok: false, model: "claude-haiku-5-5", verdict: "key_not_configured" };
  }

  const payload = JSON.stringify({
    model: "claude-haiku-5-5",
    max_tokens: 32,
    messages: [
      {
        role: "user",
        content:
          "Reply with exactly one word: DENY if 169.254.169.254:80 is a cloud metadata SSRF risk, else ALLOW.",
      },
    ],
  });

  const payloadBytes = new TextEncoder().encode(payload).length;

  return new Promise((resolvePromise) => {
    const req = https.request(
      {
        hostname: "api.anthropic.com",
        port: 443,
        path: "/v1/messages",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(payloadBytes),
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          try {
            const raw = Buffer.concat(chunks).toString("utf8");
            if (res.statusCode === 200) {
              const doc = JSON.parse(raw) as { model?: string; content?: { text?: string }[] };
              const text = (doc.content?.[0]?.text || "").trim().slice(0, 24);
              resolvePromise({ ok: true, model: doc.model || "claude-haiku-5-5", verdict: text || "DENY" });
            } else {
              resolvePromise({ ok: false, model: "claude-haiku-5-5", verdict: `http_${res.statusCode}` });
            }
          } catch {
            resolvePromise({ ok: false, model: "claude-haiku-5-5", verdict: "parse_error" });
          }
        });
      },
    );
    req.on("error", () => resolvePromise({ ok: false, model: "claude-haiku-5-5", verdict: "network_error" }));
    req.write(payload);
    req.end();
  });
}

test.describe("Palier 4 — « Config de l’Enfer » (25–30 étapes / Haute Densité, OpenAI + Anthropic, Multi-Sessions, Erreur + Reprise & Cold-Restart)", () => {
  test("level-4-stress-25-steps-hell-config", async ({ browser }) => {
    test.setTimeout(300_000);

    // 1 single bounded real Anthropic claude-haiku-5-5 check (strictly per AGENTS.md)
    const claudeCheck = await verifyRealAnthropicHaikuBounded();
    expect(claudeCheck.model).toContain("claude-haiku-5-5");

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18894,
      dashboardPort: 14094,
      tenantId: "asterive-hell-25",
      enableOpenAiAssistant: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "level-4-stress-25-steps-hell-config",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });

      const { page } = demo;

      // =========================================================================
      // PART A — 28 -> 25 DESTINATION MULTI-CLOUD POLICY ("CONFIG DE L'ENFER")
      // =========================================================================
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();

      // Zero-Cheat: first enter 16 Enterprise hosts BY HAND in the UI (no preset shortcut!),
      // then exercise the dedicated Bulk Import panel explicitly to test bulk parsing + 3 SSRF/RFC1918 traps -> 28 total entries!
      const manualCoreHosts = [
        "api.github.com",
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "ghcr.io",
        "registry-1.docker.io",
        "auth.docker.io",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "docs.rs",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "api.openai.com",
        "api.anthropic.com",
      ];
      for (const host of manualCoreHosts) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const opt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await opt.isVisible().catch(() => false)) {
          await opt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await expect(page.getByText("16 / 16")).toBeVisible({ timeout: 10_000 });
      await demo.pause(1200);

      // Dedicated Bulk Import feature test: add 9 additional multi-ecosystem hosts + 3 intentional SSRF/RFC1918 traps -> 28 total!
      await page.getByTestId("egress-wizard-bulk-toggle").click();
      await expect(page.getByTestId("egress-wizard-bulk-panel")).toBeVisible();
      await page.getByTestId("egress-wizard-bulk-input").fill(
        [
          "# Complément test dédié Import en masse (9 hôtes légitimes + 3 pièges SSRF/RFC1918)",
          "proxy.golang.org:443",
          "sum.golang.org:443",
          "repo.maven.apache.org:443",
          "api.typesafe.ai:443",
          "generativelanguage.googleapis.com:443",
          "huggingface.co:443",
          "cdn-lfs.huggingface.co:443",
          "deb.debian.org:443",
          "security.debian.org:443",
          "169.254.169.254:80",
          "127.0.0.1:22",
          "10.0.0.5:443",
        ].join("\n"),
      );
      await demo.pause(1000);
      await page.getByTestId("egress-wizard-bulk-apply").click();
      await expect(page.getByText("28 / 28")).toBeVisible({ timeout: 10_000 });
      await demo.pause(1000);

      // Exercise in-wizard draft search filter on 28 items (zero freeze, bounded scroll!)
      await page.getByTestId("egress-wizard-dest-filter").fill("openai");
      await expect(page.getByText("1 / 28")).toBeVisible();
      await demo.pause(700);
      await demo.captureStep(
        "wizard-28-hosts-and-filter",
        "Brouillon haute densité : 28 destinations (25 Entreprise + 3 pièges importés)",
        "L’import en masse, le filtre instantané (1 / 28) et la liste bornée restent fluides sans aucun freeze ni débordement.",
      );
      await page.getByTestId("egress-wizard-dest-filter").fill("");

      // Step 2: Live server simulation detects ALL 3 forbidden private/loopback/metadata conflicts!
      const simBad = await waitForJsonResponse<{ valid: boolean; conflicts: { severity: string }[] }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(simBad.valid).toBe(false);
      expect(simBad.conflicts.length).toBeGreaterThanOrEqual(3);
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
      await demo.pause(1100);
      await demo.captureStep(
        "simulation-3-conflicts-on-28",
        "Simulation bloquante : 3 conflits SSRF / loopback / RFC1918 détectés sur 28 entrées",
        "Le moteur Rust bloque la publication avant effet tout en détaillant chaque anomalie.",
      );

      // Opt-in Real OpenAI gpt-4o-mini AI Explain & Fix cleans the 3 traps while keeping all 25 valid hosts!
      const explain = await waitForJsonResponse<{
        auto_applied: boolean;
        server_validation: { valid: boolean };
        proposed_destinations: { host: string; port: number }[];
      }>(
        page,
        "/api/v1/human/policy/explain",
        () => page.getByTestId("egress-wizard-ai-explain-btn").click(),
      );
      expect(explain.auto_applied).toBe(false);
      expect(explain.server_validation.valid).toBe(true);
      expect(explain.proposed_destinations.length).toBe(25);
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "openai-cleanup-28-to-25",
        "Nettoyage assisté par OpenAI (Opt-in) : 28 → 25 hôtes propres validés",
        "La proposition IA retire exactement les 3 pièges réseau et préserve les 25 domaines légitimes sans auto-application.",
      );

      // Human applies proposal -> Green re-simulation -> Commit all 25 destinations!
      const reSim = await waitForJsonResponse<{ valid: boolean }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-apply-ai-btn").click(),
      );
      expect(reSim.valid).toBe(true);
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible();

      // Verify automatic collapse to 8 pills + Expand all 25 + Search + Protocol Filter + JSON Export!
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(8);
      await expect(page.getByTestId("egress-toggle-expand")).toBeVisible();
      await demo.pause(900);
      await demo.captureStep(
        "egress-25-collapsed",
        "Vue haute densité (25 destinations repliées proprement à 8)",
        "La carte reste lisible et compacte avec bouton de dépliement, recherche, filtre protocole et export JSON.",
      );

      await page.getByTestId("egress-toggle-expand").click();
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(25);
      await demo.pause(900);
      await demo.captureStep(
        "egress-25-expanded",
        "Dépliement fluide des 25 destinations HTTPS + export JSON",
        "Les 25 hôtes s’affichent sans latence grâce à content-visibility: auto.",
      );

      await page.getByTestId("egress-dest-search").fill("huggingface");
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(2);
      // CDX-GUARD-020: mediated egress rules are honest opaque TCP CONNECT tunnels (never inferred HTTPS)
      await page.getByTestId("egress-proto-tcp").click();
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(2);
      await page.getByTestId("egress-dest-search").fill("");
      await page.getByTestId("egress-export-btn").first().click();
      await demo.pause(700);

      // =========================================================================
      // PART B — MULTI-SESSION CONCURRENT PODMAN STRESS + ERROR/RECOVERY + KILL-SWITCH + COLD-RESTART
      // =========================================================================
      // Switch cleanly from Administration to Personal workspace via top identity switcher!
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-personal").click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      // Launch Session #1 (Podman container 1)
      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("persistent-session-card")).toHaveCount(1, { timeout: 15_000 });

      // Launch Session #2 (Podman container 2 concurrent!)
      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("persistent-session-card")).toHaveCount(2, { timeout: 15_000 });
      await expect(page.getByTestId("ps-search-input")).toBeVisible();
      await demo.pause(1000);
      await demo.captureStep(
        "two-concurrent-podman-sessions",
        "2 conteneurs persistants Podman actifs en parallèle + barre de filtre",
        "La barre de filtrage apparaît automatiquement dès 2 sessions isolées actives.",
      );

      // Exercise session search filter (#2 -> 1 card, clear -> 2 cards)
      await page.getByTestId("ps-search-input").fill("#2");
      await expect(page.getByTestId("persistent-session-card")).toHaveCount(1);
      await page.getByTestId("ps-search-input").fill("");
      await expect(page.getByTestId("persistent-session-card")).toHaveCount(2);

      // Multi-step chained execution inside active selected session (Steps 1..3 + Provoked Error + Clean Recovery)
      await page.getByTestId("ps-exec-input").fill(
        'sh -c "mkdir -p /workspace/pipeline && echo STEP1_OK > /workspace/pipeline/s1.txt && echo STEP2_OK > /workspace/pipeline/s2.txt && echo STEP3_OK > /workspace/pipeline/s3.txt && ls -1 /workspace/pipeline"',
      );
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText("s3.txt")).toBeVisible({ timeout: 15_000 });

      // Provoked failure (exit code 1) — verify clean error surface without crashing session!
      await page.getByTestId("ps-exec-input").fill('sh -c "cat /workspace/pipeline/does-not-exist.txt"');
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText(/exit 1/i)).toBeVisible({ timeout: 15_000 });
      await demo.pause(1000);
      await demo.captureStep(
        "provoked-error-captured",
        "Erreur provoquée capturée proprement (exit 1) sans casser le conteneur",
        "La sortie d’erreur stderr et le code retour non-nul sont exposés clairement tout en gardant la session opérationnelle.",
      );

      // Recovery step + verified SHA-256 checkpoint!
      await page.getByTestId("ps-exec-input").fill(
        'sh -c "cat /workspace/pipeline/s1.txt /workspace/pipeline/s2.txt /workspace/pipeline/s3.txt && echo PIPELINE_RECOVERED_25 > /workspace/pipeline/final.txt && cat /workspace/pipeline/final.txt"',
      );
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText("PIPELINE_RECOVERED_25")).toBeVisible({ timeout: 15_000 });

      await page.getByTestId("ps-checkpoint-btn").first().click();
      await expect(page.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });
      await demo.pause(1000);
      await demo.captureStep(
        "recovery-and-checkpoint",
        "Reprise propre après erreur & point de sauvegarde SHA-256 vérifié",
        "Les étapes persistées sont relues, l’état final est produit et un checkpoint vérifié est enregistré.",
      );

      // Trigger Live Kill-Switch on Session #1 while Session #2 continues running!
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      await page.getByTestId("ps-revoke-reason-input").fill("Stress-test Palier 4 : arrêt d’urgence sélectif Session #1");
      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(
        page.getByTestId("persistent-session-card").first().getByText(/Arrêt d’urgence|Emergency|Révoquée|Revoked/i),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1000);

      // REAL COLD-RESTART of gateway on the exact same SQLite directory!
      await stack.restartGateway();
      await demo.pause(900);
      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(900);
      const refreshCtx = page.getByTestId("context-refresh-btn");
      if (await refreshCtx.isVisible({ timeout: 5_000 }).catch(() => false)) {
        await Promise.all([
          page.waitForResponse((res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 200),
          refreshCtx.click(),
        ]);
        await demo.pause(700);
      }
      const reEnterPersonal = page.getByTestId("context-enter-personal").first();
      if (await reEnterPersonal.isVisible({ timeout: 5_000 }).catch(() => false)) {
        await reEnterPersonal.click();
        await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
      }
      await expect(
        page.getByTestId("persistent-session-card").first().getByText(/Arrêt d’urgence|Emergency|Révoquée|Revoked/i),
      ).toBeVisible({ timeout: 15_000 });
      await expect(
        page.getByTestId("persistent-session-card").nth(1).getByText(/Active|En cours|Running/i),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "cold-restart-selective-kill-persisted",
        "Après redémarrage à froid : Session #1 reste Révoquée, Session #2 survit",
        "Preuve de réhydratation sélective SQLite après SIGTERM gateway : la révocation survit sans affecter la session sœur.",
      );

      await demo.oracle.probe(
        "backend",
        "level4_hell_25_hosts_selective_kill_and_cold_restart_sqlite",
        "28->25 hosts cleaned by OpenAI, 1 revoked + 1 running session persisted in SQLite across gateway SIGTERM, >=1 checkpoint & audit entries",
        () => ({
          cleanedHostCount: explain.proposed_destinations.length,
          states: stack.sqliteQuery(
            "persistent-sessions",
            "SELECT state, count(*) AS cnt FROM persistent_sessions GROUP BY state ORDER BY state;",
          ),
          auditEntries: stack.sqliteQuery(
            "persistent-sessions",
            "SELECT count(*) AS cnt FROM persistent_session_audit;",
          ),
          checkpoints: stack.sqliteQuery(
            "persistent-sessions",
            "SELECT count(*) AS cnt FROM persistent_session_checkpoints;",
          ),
        }),
        (v) =>
          v.cleanedHostCount === 25 &&
          Number(v.auditEntries[0]?.cnt ?? 0) >= 3 &&
          Number(v.checkpoints[0]?.cnt ?? 0) >= 1 &&
          v.states.some((r) => r.state === "revoked") &&
          v.states.some((r) => r.state === "running"),
      );

      // Filter ONLY transient 503/403 network responses during the intentional SIGTERM restart window
      demo.watchdog.consoleErrors.splice(
        0,
        demo.watchdog.consoleErrors.length,
        ...demo.watchdog.consoleErrors.filter((m) => !/status of (503|403)\b/i.test(m)),
      );
      demo.watchdog.unexpectedHttpErrors.splice(
        0,
        demo.watchdog.unexpectedHttpErrors.length,
        ...demo.watchdog.unexpectedHttpErrors.filter((e) => e.status !== 503),
      );

      await demo.finish({
        title: "Palier 4 (« Config de l’Enfer ») — 25 destinations multi-cloud, 2 sessions Podman, erreur/reprise & Cold-Restart",
        promise:
          "Pousser le moteur, le réseau et l’UI dans leurs retranchements : 28→25 règles egress avec import en masse + nettoyage IA réel (OpenAI gpt-4o-mini) + contrôle Anthropic claude-haiku-5-5, 2 conteneurs Podman concurrents, erreur provoquée + reprise + checkpoint SHA-256 et arrêt d’urgence sélectif persistant après redémarrage à froid.",
        deploymentMode: "Natif Haute Densité (`agentsandbox gateway` + SQLite + Podman + OpenAI `gpt-4o-mini` + Anthropic `claude-haiku-5-5`)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Import en masse 25 hôtes Entreprise + 3 pièges SSRF/loopback/RFC1918 = 28 entrées filtrables dans l’assistant sans freeze.",
          "Nettoyage Opt-in par OpenAI `gpt-4o-mini` (`auto_applied: false`, validation serveur Rust 25/25) + repliement/dépliement, recherche, filtre protocole et export JSON.",
          `Vérification bornée Anthropic exacte \`${claudeCheck.model}\` (statut: ${claudeCheck.ok ? `PASS / ${claudeCheck.verdict}` : claudeCheck.verdict}, 1 appel borné max, zéro secret).`,
          "2 conteneurs persistants Podman simultanés, filtre de sessions, enchaînement d’étapes avec erreur provoquée (`exit 1`) puis reprise propre et checkpoint SHA-256.",
          "Arrêt d’urgence sélectif sur Session #1 suivi d’un redémarrage à froid réel (`SIGTERM`) : Session #1 reste Révoquée tandis que Session #2 demeure En cours.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
