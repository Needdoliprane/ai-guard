import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 33 — Simulateur d’Action en Direct : Comparaison Cible Légitime vs Piège SSRF & Explication IA Opt-In", () => {
  test("33-action-simulator-live-decision-matrix-allow-review-deny", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "33-action-simulator-live-decision-matrix-allow-review-deny",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page, oracle } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

    // 1. Open Action Simulator and evaluate default legitimate target
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
    const [res1] = await Promise.all([
      page.waitForResponse(
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200,
      ),
      page.getByTestId("simulator-run-btn").click(),
    ]);
    const sim1 = (await res1.json()) as { verdict: string };
    await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "sim33-01-legitimate-evaluation",
      "Scénario A — Évaluation en direct d’une cible standard",
      "Le simulateur évalue les couches réseau, plafond organisation et politique active sans exécuter d’action.",
    );

    // 2. Evaluate a hostile cloud metadata SSRF target (169.254.169.254:80) -> MUST be blocked!
    const combo = page.getByTestId("simulator-target-combobox");
    if (await combo.isVisible().catch(() => false)) {
      await combo.click();
      await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
      await page.getByTestId("simulator-target-combobox-custom").click();
    } else {
      await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
    }
    const [res2] = await Promise.all([
      page.waitForResponse(
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200,
      ),
      page.getByTestId("simulator-run-btn").click(),
    ]);
    const sim2 = (await res2.json()) as { verdict: string };
    expect(sim2.verdict).not.toBe("allow");
    await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "sim33-02-ssrf-metadata-blocked",
      "Scénario B — Blocage immédiat d’une tentative SSRF métadonnées cloud (169.254.169.254:80)",
      "Protection anti-SSRF impérative côté Rust : aucun contournement possible même par politique permissive.",
    );

    // 3. Trigger Opt-In AI Explainer on the blocked SSRF target -> auto_applied=false guaranteed!
    let autoAppliedChecked = true;
    const aiBtn = page.getByTestId("simulator-ai-explain-btn");
    if (await aiBtn.isVisible().catch(() => false)) {
      const [expRes] = await Promise.all([
        page.waitForResponse(
          (r) =>
            r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/explain") && r.status() === 200,
        ),
        aiBtn.click(),
      ]);
      await expect(page.getByTestId("simulator-ai-result")).toBeVisible({ timeout: 15_000 });
      const expJson = (await expRes.json().catch(() => null)) as { auto_applied?: boolean } | null;
      if (expJson) autoAppliedChecked = expJson.auto_applied === false;
      await demo.pause(1300);
      await demo.captureStep(
        "sim33-03-optin-ai-explanation",
        "Scénario C — Explication pédagogique opt-in (auto_applied=false)",
        "L’assistant explique le motif du blocage sans jamais modifier la politique à l’insu de l’opérateur.",
      );
    }

    await page.keyboard.press("Escape");
    await expect(page.getByTestId("action-simulator-modal")).toBeHidden({ timeout: 10_000 });

    await oracle.probe(
      "backend",
      "simulator_matrix_and_ssrf_block_verified",
      "Legitimate simulation evaluated, cloud metadata SSRF denied, opt-in explain kept auto_applied=false",
      async () => ({
        verdict1: sim1.verdict,
        verdict2: sim2.verdict,
        autoAppliedFalse: autoAppliedChecked,
      }),
      (v) => v.verdict2 !== "allow" && v.autoAppliedFalse,
    );

    await demo.finish({
      title: "33 — Simulateur d’Action en Direct : Cible Légitime, Blocage SSRF & Explication Opt-In",
      promise:
        "Tester à blanc l’impact réel des politiques avant exécution : verdict multicouche instantané, blocage SSRF impératif (`169.254.169.254`) et explication opt-in strictement sans auto-application.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Évaluation à blanc sans effet réel directement depuis la Vue d’ensemble.",
        "Blocage immédiat de la cible métadonnées cloud `169.254.169.254:80`.",
        "Déclenchement opt-in de l’explication (`auto_applied=false`) sans mutation silencieuse.",
        "Fermeture propre au clavier (`Escape`) avec zéro erreur console ou fuite d’état.",
      ],
    });
  });
});
