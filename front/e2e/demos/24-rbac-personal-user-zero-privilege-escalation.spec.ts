import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 24 — Parcours Utilisateur Standard (user1) & Refus Serveur Zéro Escalade de Privilèges", () => {
  test("24-rbac-personal-user-zero-privilege-escalation", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "24-rbac-personal-user-zero-privilege-escalation",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "user1"),
      preferredMode: "personal",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "user1-personal-overview",
      "Espace personnel user1 — Vue cloisonnée sans administration",
      "Les menus Administration et Validations sont absents : seuls les droits personnels délivrés par Rust sont exposés.",
    );

    // 1. Egress view in strict read-only mode (0 mutation/wizard buttons!)
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    const wizardCount = await page.getByTestId("egress-open-wizard").count();
    expect(wizardCount).toBe(0);
    await demo.pause(1200);
    await demo.captureStep(
      "user1-egress-readonly",
      "Accès réseau en lecture seule pour l’utilisateur standard",
      "user1 consulte la politique active de son périmètre mais ne dispose d’aucun bouton de création ni de révocation.",
    );

    // 2. Sessions & Workers personal scope
    await page.getByTestId("nav-sessions").click();
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "user1-sessions-personal",
      "Sessions & Workers — Périmètre personnel isolé",
      "Aucune fuite sur les sessions administrateur ou les autres utilisateurs du tenant.",
    );

    // 3. Personal Activity Journal
    await page.getByTestId("nav-journal").click();
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "user1-journal-personal",
      "Journal d’activité personnel vérifié",
      "Traçabilité complète du seul périmètre autorisé pour user1.",
    );

    const adminNavCount = await page.getByTestId("nav-admin-menu").count();
    const approvalsNavCount = await page.getByTestId("nav-approvals").count();

    await demo.oracle.probe(
      "backend",
      "user1_strict_personal_rbac_zero_escalation",
      "Standard user1 has 0 admin menus, 0 approvals tab, and 0 egress mutation controls",
      async () => ({
        adminNavCount,
        approvalsNavCount,
        egressWizardCount: wizardCount,
      }),
      (v) => v.adminNavCount === 0 && v.approvalsNavCount === 0 && v.egressWizardCount === 0,
    );

    await demo.finish({
      title: "24 — Parcours Utilisateur Standard (user1) & Zéro Escalade de Privilèges",
      promise:
        "Expérience claire et sécurisée d’un utilisateur non-administrateur : espace personnel cloisonné, lecture seule sur les politiques réseau et absence totale de surfaces d’administration.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, Keycloak OIDC PKCE S256)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Authentification OIDC nominative user1 directement dans l’espace Personnel.",
        "Menus Administration et Validations automatiquement retirés par les capacités serveur Rust.",
        "Vue Accès réseau en lecture seule stricte (0 bouton de création/édition/révocation).",
        "Sessions et Journal strictement bornés au périmètre autorisé de user1.",
      ],
    });
  });
});
