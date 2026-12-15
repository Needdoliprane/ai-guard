import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 07 — Isolation multi-tenants stricte (Entreprise A vs B vs Individuel) & Quotas", () => {
  test("07-multi-tenant-isolation-and-quotas", async ({ browser }) => {
    // Part 1 (recorded video): Entreprise A (Astérive) Admin — sees ONLY Entreprise A + quotas
    const demo = await openOidcDemoSession(browser, {
      slug: "07-multi-tenant-isolation-and-quotas",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-memberships").click();
    await expect(page.getByTestId("users-view")).toBeVisible();
    await demo.pause(1500);
    // Assert zero leak of Entreprise B
    const bodyA = (await page.locator("body").textContent()) ?? "";
    expect(bodyA.toLowerCase()).not.toContain("boréal");
    await demo.captureStep(
      "entreprise-a-asterive-members",
      "Entreprise A (Astérive) — Membres strictement cloisonnés",
      "admin-entreprise-a voit uniquement les membres d’Entreprise A (Astérive), avec zéro visibilité sur Entreprise B (Boréal).",
    );

    // Show Quotas & Usage for Entreprise A
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-usage").click();
    await expect(page.getByTestId("usage-view")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "entreprise-a-quotas",
      "Plafonds et quotas d’allocation d’Entreprise A",
      "Vue dédiée des quotas CPU/RAM/workers par tenant (non facturable V1) isolée par organisation.",
    );

    // Part 2 (live cross-verification in parallel isolated context): Entreprise B (Boréal) Admin
    const ctxB = await openOidcDemoSession(browser, {
      slug: "07-multi-tenant-isolation-and-quotas/.tmp-b",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-b"),
      preferredMode: "administration",
    });
    try {
      await ctxB.page.getByTestId("nav-admin-menu").click();
      await ctxB.page.getByTestId("nav-admin-memberships").click();
      await expect(ctxB.page.getByTestId("users-view")).toBeVisible();
      await ctxB.pause(1200);
      const bodyB = (await ctxB.page.locator("body").textContent()) ?? "";
      expect(bodyB.toLowerCase()).not.toContain("astérive");
      await ctxB.page.screenshot({
        path: `${demo.stepsDir}/03-entreprise-b-boreal-members.png`,
        fullPage: false,
      });
      demo.steps.push({
        index: 3,
        filename: "03-entreprise-b-boreal-members.png",
        title: "Entreprise B (Boréal) — Cloisonnement symétrique vérifié",
        detail: "admin-entreprise-b voit uniquement Boréal, zéro fuite d’Astérive.",
      });
      await ctxB.watchdog.assertClean();
      await demo.oracle.probe(
        "backend",
        "cross_tenant_isolation_a_vs_b_and_header_spoof_refused",
        "Entreprise A never sees Boréal, Entreprise B never sees Astérive, and spoofed X-Tenant-Id cannot cross tenants",
        async () => {
          const spoofRes = await ctxB.page.request.get(`${DEMO_LIVE_URL}/api/v1/human/identity`, {
            headers: { "X-Tenant-Id": "entreprise-a" },
          });
          const body = await spoofRes.text();
          return {
            aClean: !bodyA.toLowerCase().includes("boréal"),
            bClean: !bodyB.toLowerCase().includes("astérive"),
            spoofStatus: spoofRes.status(),
            spoofLeaksA: body.toLowerCase().includes("astérive"),
          };
        },
        (v) => v.aClean && v.bClean && !v.spoofLeaksA,
      );
    } finally {
      await ctxB.context.close();
    }

    // Part 3 (live cross-verification): Individual B2C user1 -> zero admin menus, zero 403 screens
    const ctxU1 = await openOidcDemoSession(browser, {
      slug: "07-multi-tenant-isolation-and-quotas/.tmp-u1",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "user1"),
      preferredMode: "personal",
    });
    try {
      await expect(ctxU1.page.getByTestId("nav-admin-menu")).toHaveCount(0);
      await expect(ctxU1.page.getByTestId("egress-open-wizard")).toHaveCount(0);
      await expect(ctxU1.page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await ctxU1.pause(1200);
      await ctxU1.page.screenshot({
        path: `${demo.stepsDir}/04-user1-individual-isolated.png`,
        fullPage: false,
      });
      demo.steps.push({
        index: 4,
        filename: "04-user1-individual-isolated.png",
        title: "Utilisateur individuel (`user1`) — Espace personnel isolé",
        detail: "Aucun menu d’administration ni bouton d’écriture global affiché, zéro écran d’erreur 403.",
      });
      await ctxU1.watchdog.assertClean();
      await demo.oracle.probe(
        "backend",
        "individual_b2c_zero_admin_surface",
        "user1 has 0 admin menus and 0 egress wizard buttons",
        async () => ({
          adminMenus: await ctxU1.page.getByTestId("nav-admin-menu").count(),
          egressWizardBtns: await ctxU1.page.getByTestId("egress-open-wizard").count(),
        }),
        (v) => v.adminMenus === 0 && v.egressWizardBtns === 0,
      );
    } finally {
      await ctxU1.context.close();
    }

    // Clean up temporary subdirs created for parallel B/U1 captures
    const { rmSync } = await import("node:fs");
    rmSync(`${demo.outDir}/.tmp-b`, { recursive: true, force: true });
    rmSync(`${demo.outDir}/.tmp-u1`, { recursive: true, force: true });

    await demo.finish({
      title: "07 — Isolation multi-tenants stricte (Entreprise A vs B vs Individuel) & Quotas",
      promise:
        "Cloisonnement hermétique par tenant dérivé de l’identité authentifiée (Astérive vs Boréal vs Individuel B2C) avec quotas dédiés et zéro fuite inter-client.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, 8 tenants / 21 comptes Keycloak)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Entreprise A (`admin-entreprise-a`) : membres et quotas Astérive uniquement, zéro donnée Boréal.",
        "Entreprise B (`admin-entreprise-b`) : isolation symétrique vérifiée en temps réel, zéro donnée Astérive.",
        "Utilisateur individuel (`user1`) : espace personnel épuré sans aucun contrôle d’administration.",
        "Plafonds de quotas par tenant affichés et appliqués côté serveur Rust.",
      ],
    });
  });
});
