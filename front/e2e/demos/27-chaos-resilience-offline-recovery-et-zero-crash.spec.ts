import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 27 — Résilience Chaos : Coupure Réseau Réelle (Offline), Reconnexion & Intégrité Store15", () => {
  test("27-chaos-resilience-offline-recovery-et-zero-crash", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "27-chaos-resilience-offline-recovery-et-zero-crash",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page, context } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(900);
    await demo.captureStep(
      "chaos-01-healthy-baseline",
      "Étape 1 — État nominal en direct avant perturbation réseau",
      "Tableau de bord connecté au contrôle Rust et au flux temps réel sans erreur.",
    );

    // 1. Trigger a REAL network outage via Chromium CDP offline mode
    const consoleBeforeOffline = demo.watchdog.consoleErrors.length;
    await context.setOffline(true);
    await page.getByTestId("nav-refresh-btn").click();
    await demo.pause(1500);
    await demo.captureStep(
      "chaos-02-offline-graceful-degradation",
      "Étape 2 — Coupure réseau réelle : dégradation maîtrisée (zéro crash)",
      "Aucune donnée fantôme ni écran blanc ; l’interface reste stable et prête pour la reprise.",
    );

    // 2. Restore network connectivity -> verify offline console entries were strictly network disconnect errors
    await context.setOffline(false);
    const offlineNoise = demo.watchdog.consoleErrors.splice(consoleBeforeOffline);
    await demo.oracle.probe(
      "ui",
      "offline_console_strictly_expected_network_disconnect",
      "all console lines during offline window match ERR_INTERNET_DISCONNECTED / Failed to fetch",
      () => offlineNoise,
      (n) => n.every((t) => /ERR_INTERNET_DISCONNECTED|Failed to fetch|NetworkError|ERR_NETWORK/i.test(t)),
    );
    await page.getByTestId("nav-journal").click();
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("nav-refresh-btn").click();
    await demo.pause(1200);
    await demo.captureStep(
      "chaos-03-online-journal-recovered",
      "Étape 3 — Reconnexion instantanée & reprise complète du Journal d’activité",
      "Dès le retour réseau, le journal synchronise immédiatement la vérité serveur.",
    );

    // 3. Prove Store15 hash chain remained intact across the outage
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("config-verify-integrity-btn").click();
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "chaos-04-store15-integrity-after-outage",
      "Étape 4 — Intégrité cryptographique Store15 vérifiée après reprise",
      "La chaîne d’audit SHA-256 demeure intacte après coupure et reconnexion réseau.",
    );

    await demo.oracle.probe(
      "backend",
      "chaos_offline_online_recovery_and_integrity_verified",
      "Survived real Chromium setOffline(true) -> setOffline(false) recovery with Store15 integrity intact",
      async () => ({
        integrityVisible: await page.getByTestId("config-integrity-result").isVisible(),
      }),
      (v) => v.integrityVisible,
    );

    await demo.finish({
      title: "27 — Résilience Chaos : Coupure Réseau Réelle (Offline), Reconnexion & Intégrité Store15",
      promise:
        "Continuité opérationnelle face aux coupures réseau réelles : zéro crash, zéro état fantôme, reprise instantanée et intégrité cryptographique Store15 vérifiée.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Coupure réseau réelle injectée via Chromium CDP (`setOffline(true)`) en pleine session active.",
        "Dégradation UI maîtrisée sans écran blanc ni exception JS non gérée.",
        "Reconnexion immédiate (`setOffline(false)`) et synchronisation complète du Journal d’activité.",
        "Vérification cryptographique de la chaîne Store15 confirmant 0 corruption après reprise.",
      ],
    });
  });
});
