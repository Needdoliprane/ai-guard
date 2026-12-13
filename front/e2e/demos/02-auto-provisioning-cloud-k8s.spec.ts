import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import {
  DEMO_DEV_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 02 — Provisionnement & supervision Cloud / Kubernetes", () => {
  test("02-auto-provisioning-cloud-k8s", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "02-auto-provisioning-cloud-k8s",
      baseUrl: DEMO_DEV_URL,
      credentials: resolveDemoCredentials("dev", "admin"),
      preferredMode: "administration",
      preferredTenantId: "entreprise-a",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "k8s-overview",
      "Tableau de bord Kubernetes DEV (`deployment_mode: kubernetes`)",
      "Interface adaptative Kubernetes/Cloud sur Talos v1.37.4 promouvant directement Flotte, Utilisateurs, Quotas et Paramètres dans la barre principale.",
    );

    // Navigate to Fleet / Supervision (top-level tab in kubernetes mode!)
    const supTab = page.getByTestId("nav-supervision");
    if (await supTab.isVisible().catch(() => false)) {
      await supTab.click();
    } else {
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-supervision").click();
    }
    await expect(page.getByTestId("supervision-view")).toBeVisible();
    await demo.pause(1500);
    const workersTab = page.getByTestId("supervision-tab-workers");
    if (await workersTab.isVisible().catch(() => false)) {
      await workersTab.click();
      await demo.pause(1300);
    }
    const brokersTab = page.getByTestId("supervision-tab-brokers");
    if (await brokersTab.isVisible().catch(() => false)) {
      await brokersTab.click();
      await demo.pause(1200);
    }
    await demo.captureStep(
      "k8s-fleet-supervision",
      "Supervision temps réel de la flotte (Workers & Brokers)",
      "Vue unifiée par tenant des workers, brokers et ressources provisionnées sur le cluster Kubernetes.",
    );

    // Navigate to Configuration & run on-demand audit integrity check
    const cfgTab = page.getByTestId("nav-configuration");
    if (await cfgTab.isVisible().catch(() => false)) {
      await cfgTab.click();
    } else {
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-configuration").click();
    }
    await expect(page.getByTestId("config-view")).toBeVisible();
    await demo.pause(1300);
    const verifyBtn = page.getByTestId("config-verify-integrity-btn");
    if (await verifyBtn.isVisible().catch(() => false)) {
      await verifyBtn.click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
    }
    await demo.captureStep(
      "k8s-configuration-integrity",
      "Attestation politique active & intégrité cryptographique K8s",
      "Contrôle en un clic de la chaîne d’audit et de la configuration active sur le cluster Talos DEV (TLS strict + PSS restricted).",
    );

    // Oracle 2 — verify real Kubernetes DEV cluster deployments, immutable digests & audit integrity
    await demo.oracle.probe(
      "runtime",
      "k8s_dev_deployments_ready_and_immutable",
      "gateway, dashboard & ingress Deployments Ready >= 1 with @sha256: digests and non-root PSS",
      () => {
        const res = spawnSync(
          "bash",
          [
            "-lc",
            "source ~/homelab-k8s/env.sh >/dev/null 2>&1; kubectl --context dev -n ai-guard get deploy gateway dashboard ingress -o json",
          ],
          { encoding: "utf8" },
        );
        if (res.status !== 0) return { error: (res.stderr || "").trim().slice(0, 200) };
        const doc = JSON.parse(res.stdout ?? "{}") as {
          items: Array<{
            metadata: { name: string };
            status?: { readyReplicas?: number };
            spec: {
              template: {
                spec: {
                  securityContext?: { runAsNonRoot?: boolean };
                  containers: Array<{ image: string; securityContext?: { runAsNonRoot?: boolean } }>;
                };
              };
            };
          }>;
        };
        return doc.items.map((d) => ({
          name: d.metadata.name,
          readyReplicas: d.status?.readyReplicas ?? 0,
          immutableDigest: d.spec.template.spec.containers.every((c) => c.image.includes("@sha256:")),
          runAsNonRoot:
            d.spec.template.spec.securityContext?.runAsNonRoot === true ||
            d.spec.template.spec.containers.every((c) => c.securityContext?.runAsNonRoot === true),
        }));
      },
      (v) =>
        Array.isArray(v) &&
        v.length === 3 &&
        v.every((d) => d.readyReplicas >= 1 && d.immutableDigest && d.runAsNonRoot),
    );

    await demo.oracle.probe(
      "audit",
      "k8s_dev_audit_integrity_panel_verified",
      "on-demand audit integrity check completed visibly on DEV cluster",
      async () => await page.getByTestId("config-integrity-result").isVisible(),
      (v) => v === true,
    );

    await demo.finish({
      title: "02 — Provisionnement automatique & supervision Kubernetes / Cloud",
      promise:
        "Déploiement Kubernetes durci (Talos v1.37.4, PSS restricted, image immuable @sha256:..., TLS cert-manager) avec navigation Cloud/K8s, supervision Flotte et attestation cryptographique.",
      deploymentMode: "Kubernetes Homelab DEV (`Talos v1.37.4`, `deployment_mode: kubernetes`)",
      targetUrl: DEMO_DEV_URL,
      highlights: [
        "Mode `kubernetes` détecté et servi en HTTPS strict (`https://ai-guard.dev.k8s.home.arpa`).",
        "Promotion adaptative des onglets Flotte, Utilisateurs, Quotas et Paramètres.",
        "Supervision unifiée des brokers, workers et ressources par tenant.",
        "Vérification d’intégrité cryptographique à la demande sur la chaîne d’audit du cluster.",
      ],
    });
  });
});
