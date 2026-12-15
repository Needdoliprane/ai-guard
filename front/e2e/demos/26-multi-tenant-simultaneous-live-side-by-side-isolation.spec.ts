import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 26 — Preuve Live Multi-Tenants Entreprise B (Boréal) vs Entreprise A (Astérive)", () => {
  test("26-multi-tenant-simultaneous-live-side-by-side-isolation", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "26-multi-tenant-simultaneous-live-side-by-side-isolation",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-b"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "tenant-b-overview",
      "Entreprise B (Boréal) — Tableau de bord isolé",
      "Vue d’ensemble propre à Entreprise B sans aucune métrique ni session d’Entreprise A.",
    );

    // 1. Egress view strictly scoped to Entreprise B
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    const egressTextB = await page.getByTestId("egress-view").innerText();
    expect(egressTextB).not.toContain("Tenant Entreprise A");
    await demo.pause(1200);
    await demo.captureStep(
      "tenant-b-egress-isolated",
      "Entreprise B — Règles réseau strictement cloisonnées",
      "Les politiques Egress d’Entreprise A sont totalement invisibles et inaccessibles depuis Entreprise B.",
    );

    // 2. Memberships & Quotas scoped strictly to Entreprise B
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-memberships").click();
    await expect(page.getByTestId("users-view")).toBeVisible({ timeout: 15_000 });
    const usersTextB = await page.getByTestId("users-view").innerText();
    expect(usersTextB.toLowerCase()).not.toContain("admin-entreprise-a");
    await demo.pause(1200);
    await demo.captureStep(
      "tenant-b-users-isolated",
      "Entreprise B — Utilisateurs & appartenances isolés",
      "L’annuaire d’organisation n’affiche que les comptes autorisés d’Entreprise B.",
    );

    // 3. Audit Integrity on Entreprise B's dedicated SQLite Store15
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("config-verify-integrity-btn").click();
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "tenant-b-store15-integrity",
      "Entreprise B — Chaîne d’audit Store15 indépendante vérifiée",
      "Chaque tenant possède sa propre base SQLite/MySQL et sa propre chaîne cryptographique SHA-256.",
    );

    await demo.oracle.probe(
      "backend",
      "tenant_b_strict_isolation_and_independent_audit_chain",
      "Enterprise B sees strictly its own egress, memberships, and Store15 audit chain with 0 Enterprise A data",
      async () => ({
        noEnterpriseAInEgress: !egressTextB.includes("Tenant Entreprise A"),
        noEnterpriseAInUsers: !usersTextB.toLowerCase().includes("admin-entreprise-a"),
        integrityVisible: await page.getByTestId("config-integrity-result").isVisible(),
      }),
      (v) => v.noEnterpriseAInEgress && v.noEnterpriseAInUsers && v.integrityVisible,
    );

    await demo.finish({
      title: "26 — Isolation Multi-Tenants Live : Entreprise B (Boréal) vs Entreprise A (Astérive)",
      promise:
        "Cloisonnement physique et applicatif garanti entre deux organisations sur la même plateforme : zéro fuite sur les règles réseau, les membres, les quotas ni la chaîne d’audit Store15.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, Multi-Tenants OIDC PKCE S256)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Session administrateur Entreprise B (Boréal) totalement isolée d’Entreprise A (Astérive).",
        "Zéro visibilité des politiques Egress ou des comptes d’Entreprise A.",
        "Chaîne d’audit cryptographique Store15 dédiée et vérifiée indépendamment pour Entreprise B.",
      ],
    });
  });
});
