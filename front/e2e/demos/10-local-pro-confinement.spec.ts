import { expect, test } from "@playwright/test";
import {
  DEMO_OSS_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 10 — Confinement local Local Pro (hors réseau, Zero-Secret & refus fail-closed)", () => {
  test("10-local-pro-confinement", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "10-local-pro-confinement",
      baseUrl: DEMO_OSS_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1100);

    // 1. Open Action Simulator on offline rust-rules stack (zero cloud egress)
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    await demo.pause(1000);

    // Test external IP connection (1.1.1.1:443) in strict mode -> DENIED fail-closed
    const targetCombo = page.getByTestId("simulator-target-combobox");
    if (await targetCombo.isVisible().catch(() => false)) {
      await targetCombo.click();
      await page.getByTestId("simulator-target-combobox-search").fill("1.1.1.1:443");
      await page.getByTestId("simulator-target-combobox-custom").click();
    } else {
      await page.getByTestId("simulator-target-input").fill("1.1.1.1:443");
    }
    const simExt = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simExt.verdict).toBe("deny");
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "local-pro-external-deny",
      "Refus fail-closed de toute tentative de sortie externe (`1.1.1.1:443`)",
      "En confinement strict hors réseau (aligné sur `local-pro allow_external=false` vérifié au noyau macOS Seatbelt), toute IP externe est refusée.",
    );

    // 2. Test secret access (.env) -> DENIED (Zero-Secret)
    const kindCombo = page.getByTestId("simulator-action-kind");
    await kindCombo.click();
    const secretOpt = page.getByTestId("simulator-action-kind-option-secret_access");
    if (await secretOpt.isVisible().catch(() => false)) {
      await secretOpt.click();
    } else {
      await page.keyboard.press("Escape");
    }
    const targetInput = page.getByTestId("simulator-target-input");
    if (await targetInput.isVisible().catch(() => false)) {
      await targetInput.fill(".env");
    }
    const simSec = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simSec.verdict).toBe("deny");
    await demo.pause(1400);
    await demo.captureStep(
      "local-pro-zero-secret-deny",
      "Garantie Zero-Secret — Blocage d’accès à `.env`",
      "Aucune clé LLM ou secret hôte ne traverse la frontière du worker (vérifié aussi par `env_clear()` dans `agentsandbox local-pro run`).",
    );

    // 3. Opt-in deterministic offline analyzer explanation
    const explain = await waitForJsonResponse<{ auto_applied: boolean; source: string }>(
      page,
      "/api/v1/human/policy/explain",
      () => page.getByTestId("simulator-ai-explain-btn").click(),
    );
    expect(explain.auto_applied).toBe(false);
    await expect(page.getByTestId("simulator-ai-result")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "local-pro-deterministic-explain",
      "Analyseur déterministe hors-ligne (zéro appel cloud)",
      "Explication claire de la décision de confinement sans aucune requête réseau sortante.",
    );
    await page.keyboard.press("Escape");

    await demo.oracle.probe(
      "backend",
      "local_pro_fail_closed_external_and_secret_denied",
      "1.1.1.1:443 denied, .env secret_access denied, deterministic explain auto_applied=false",
      () => ({
        externalVerdict: simExt.verdict,
        secretVerdict: simSec.verdict,
        explainAutoApplied: explain.auto_applied,
        explainSource: explain.source,
      }),
      (v) => v.externalVerdict === "deny" && v.secretVerdict === "deny" && v.explainAutoApplied === false,
    );

    await demo.finish({
      title: "10 — Confinement local Local Pro (`allow_external=false` & Zero-Secret)",
      promise:
        "Exécution confinée hors réseau (`allow_external=false` non négociable, MacosSeatbelt / Linux Bubblewrap+seccomp-BPF), Worker Zero-Secret et évaluation déterministe hors-ligne.",
      deploymentMode: "Mode local autonome hors-ligne (`ai-guard-oss` `rust-rules`) + noyau `MacosSeatbelt` vérifié en Mission A (`13/13` PASS)",
      targetUrl: DEMO_OSS_URL,
      highlights: [
        "Refus fail-closed immédiat sur tentative externe `1.1.1.1:443` en mode strict.",
        "Blocage Zero-Secret sur tentative de lecture `.env` (doublé au noyau par `agentsandbox local-pro run`).",
        "Analyseur déterministe hors-ligne sans aucune dépendance cloud.",
        "Complété par la preuve noyau réelle `MacosSeatbelt` (`allow_external=true` refusé, `https://1.1.1.1/` bloqué par le noyau, `OPENAI_API_KEY` nettoyée).",
      ],
    });
  });
});
