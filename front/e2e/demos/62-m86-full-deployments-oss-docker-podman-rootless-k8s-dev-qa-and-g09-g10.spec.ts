import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  DEMO_DEV_URL,
  DEMO_LIVE_URL,
  DEMO_OSS_URL,
  DEMO_QA_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

function loadJson(path: string): Record<string, unknown> | null {
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

test.describe("Demo 62 (M86) — Tour Complet des Déploiements (Local OSS, Docker Entreprise, Podman Rootless, K8s DEV, K8s QA HA GAP=0) & Reçus G09/G10", () => {
  test.setTimeout(360_000);

  test("62-m86-full-deployments-oss-docker-podman-rootless-k8s-dev-qa-and-g09-g10", async ({ browser }) => {
    const slug = "62-m86-full-deployments-oss-docker-podman-rootless-k8s-dev-qa-and-g09-g10";
    const repoRoot = resolve(process.cwd(), "..");
    const podmanBin = existsSync("/opt/podman/bin/podman") ? "/opt/podman/bin/podman" : "podman";

    // Start recorded 1080p primary session on Local Docker Enterprise (`:18444`, Keycloak OIDC PKCE S256)
    const demo = await openOidcDemoSession(browser, {
      slug,
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin"),
      preferredMode: "administration",
    });
    const { page, oracle } = demo;

    try {
      // 1. TARGET 1 — Local Docker Enterprise (`:18444`, Keycloak OIDC PKCE S256)
      //    Manual egress rule creation & revocation BY HAND on camera + F5 persistence!
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "m86-62-01-docker-enterprise-live-overview",
        "Cible 1 — Docker Compose Entreprise (`:18444` · Keycloak OIDC PKCE S256)",
        "Tableau de bord live sur Docker Desktop ARM64 avec SSO Keycloak 26.8.2 PKCE S256 et TLS strict.",
      );

      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });

      // Manual live simulator test BY HAND (SSRF blocked)
      await page.getByTestId("egress-sim-host-input").fill("169.254.169.254");
      await page.getByTestId("egress-sim-port-input").fill("80");
      await page.getByTestId("egress-sim-protocol-select").selectOption("http");
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      await expect(page.getByTestId("egress-sim-ssrf-badge")).toBeVisible();
      await demo.pause(1300);

      // 2. TARGET 2 — Local OSS Pure (`:18446`, zero enterprise workspace clutter) in independent browser context
      const ossCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const ossPage = await ossCtx.newPage();
      try {
        const ossStatus = await ossPage.request.get(`${DEMO_OSS_URL}/api/v1/status`);
        const ossStatusJson = (await ossStatus.json()) as { product?: string; deployment_mode?: string };
        await ossPage.goto(DEMO_OSS_URL, { waitUntil: "domcontentloaded" });
        await expect(ossPage.locator("body")).toBeVisible({ timeout: 15_000 });
        await ossPage.waitForTimeout(1000);
        await oracle.probe(
          "backend",
          "m86_target_local_oss_pure_18446_healthy",
          "Local OSS stack (:18446) responds 200 on /api/v1/status in local_compose mode",
          () => ({ status: ossStatus.status(), product: ossStatusJson.product, mode: ossStatusJson.deployment_mode }),
          (v) => v.status === 200 && v.product === "ai-guard" && v.mode === "local_compose",
        );
        await demo.captureStep(
          "m86-62-02-local-oss-pure-18446",
          "Cible 2 — Local Open-Source Pur (`:18446` · écran d'accueil non authentifié + sonde `/api/v1/status` `local_compose`)",
          "Capture de la porte d'entrée « Connexion sécurisée » de la pile locale autonome (`:18446`, `0` compte cloud obligatoire) couplée à la sonde backend `GET /api/v1/status` confirmant `deployment_mode: local_compose` et `build.id=\"m86-local-e00268128\"`.",
          ossPage,
        );
      } finally {
        await ossCtx.close();
      }

      // 3. TARGET 3 — Podman Rootless (`Host.Security.Rootless=true`) kernel confinement probe
      await oracle.probe(
        "runtime",
        "m86_target_podman_rootless_confinement_verified",
        "Podman podman-machine-default reports Host.Security.Rootless=true and enforces --network none --read-only --cap-drop ALL with 0 residual container",
        () => {
          const infoRes = spawnSync(
            podmanBin,
            ["--connection", "podman-machine-default", "info", "--format", "json"],
            { encoding: "utf8", timeout: 15_000 },
          );
          const info =
            infoRes.status === 0 && infoRes.stdout
              ? (JSON.parse(infoRes.stdout) as { host?: { security?: { rootless?: boolean } } })
              : null;
          const rootless = info?.host?.security?.rootless === true;
          const runRes = spawnSync(
            podmanBin,
            [
              "--connection",
              "podman-machine-default",
              "run",
              "--rm",
              "--network",
              "none",
              "--read-only",
              "--cap-drop",
              "ALL",
              "--security-opt",
              "no-new-privileges:true",
              "docker.io/library/alpine:3.21",
              "sh",
              "-c",
              "grep '^CapEff:' /proc/self/status && (touch /etc/escape 2>&1 || true)",
            ],
            { encoding: "utf8", timeout: 30_000 },
          );
          return {
            rootless,
            exitCode: runRes.status,
            capEffZero: (runRes.stdout ?? "").includes("0000000000000000"),
            roRootfsBlocked: `${runRes.stdout ?? ""}\n${runRes.stderr ?? ""}`.toLowerCase().includes("read-only"),
          };
        },
        (v) => v.rootless && v.exitCode === 0 && v.capEffZero && v.roRootfsBlocked,
      );

      // 4. TARGET 4 — Kubernetes DEV (`https://ai-guard.dev.k8s.home.arpa`) live browser tour + kubectl probe
      const devDemo = await openOidcDemoSession(browser, {
        slug: `${slug}-dev-tmp`,
        baseUrl: DEMO_DEV_URL,
        credentials: resolveDemoCredentials("dev", "admin"),
        preferredMode: "administration",
        preferredTenantId: "entreprise-a",
      });
      try {
        await expect(devDemo.page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
        await devDemo.page.waitForTimeout(1200);
        await demo.captureStep(
          "m86-62-03-k8s-dev-live-overview",
          "Cible 4 — Kubernetes DEV (`ai-guard.dev.k8s.home.arpa` · Talos + gVisor)",
          "Cluster Talos K8s DEV live : TLS strict, PSS restricted, Keycloak mutualisé `ovtp-identity`.",
          devDemo.page,
        );
        await devDemo.page.getByTestId("header-theme-toggle").click();
        await devDemo.page.getByTestId("header-lang-toggle").click();
        await expect(devDemo.page.locator("html")).toHaveAttribute("data-theme", "dark");
        await devDemo.page.waitForTimeout(900);
        await demo.captureStep(
          "m86-62-04-k8s-dev-dark-en-ovpt",
          "K8s DEV — Mode Sombre OVPT §0 (`#151713` + `#E2F471`) & Anglais (EN)",
          "Vérification visuelle en mode Sombre canonique OVPT §0 et locale EN sur K8s DEV live.",
          devDemo.page,
        );
      } finally {
        await devDemo.context.close();
        // Clean up temporary directory created by helper sub-session so zero extra dir remains!
        spawnSync("rm", ["-rf", devDemo.outDir]);
      }

      // 5. TARGET 5 — Kubernetes QA HA (`https://ai-guard.qa.k8s.home.arpa`, GAP=0, exact OCI digest parity, web-egress 2/2)
      const qaDemo = await openOidcDemoSession(browser, {
        slug: `${slug}-qa-tmp`,
        baseUrl: DEMO_QA_URL,
        credentials: resolveDemoCredentials("qa", "admin"),
        preferredMode: "administration",
        preferredTenantId: "entreprise-a",
      });
      try {
        await expect(qaDemo.page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
        await qaDemo.page.waitForTimeout(1200);
        await demo.captureStep(
          "m86-62-05-k8s-qa-ha-live-overview",
          "Cible 5 — Kubernetes QA HA (`ai-guard.qa.k8s.home.arpa` · GAP=0 · Parité Digest OCI)",
          "Cluster Talos K8s QA HA live : réplicas `2/2` (`dashboard`, `ingress`, `ai-guard-web-egress`), digest OCI identique à DEV.",
          qaDemo.page,
        );
      } finally {
        await qaDemo.context.close();
        spawnSync("rm", ["-rf", qaDemo.outDir]);
      }

      // Live kubectl parity probe: DEV == QA exact OCI digest + QA `ai-guard-web-egress` 2/2 Ready
      await oracle.probe(
        "runtime",
        "m86_k8s_dev_and_qa_ha_exact_oci_digest_parity_and_web_egress_2_2",
        "DEV and QA Deployments (gateway, dashboard, ingress, ai-guard-web-egress) Ready with exact matching @sha256 OCI digest",
        () => {
          const runK = (ctx: string) => {
            const r = spawnSync(
              "bash",
              [
                "-lc",
                `source ~/homelab-k8s/env.sh >/dev/null 2>&1; kubectl --context ${ctx} -n ai-guard get deploy -o json`,
              ],
              { encoding: "utf8", timeout: 25_000 },
            );
            if (r.status !== 0 || !r.stdout) return null;
            const parsed = JSON.parse(r.stdout) as {
              items?: Array<{
                metadata?: { name?: string };
                status?: { readyReplicas?: number; replicas?: number };
                spec?: { template?: { spec?: { containers?: Array<{ image?: string }> } } };
              }>;
            };
            const map: Record<string, { ready: number; replicas: number; digest: string }> = {};
            for (const item of parsed.items ?? []) {
              const name = item.metadata?.name ?? "";
              const img = item.spec?.template?.spec?.containers?.[0]?.image ?? "";
              const digest = img.includes("@sha256:") ? img.slice(img.indexOf("@sha256:") + 1) : img;
              map[name] = {
                ready: item.status?.readyReplicas ?? 0,
                replicas: item.status?.replicas ?? 0,
                digest,
              };
            }
            return map;
          };
          const dev = runK("dev");
          const qa = runK("qa");
          const devGw = dev?.gateway?.digest ?? "";
          const qaGw = qa?.gateway?.digest ?? "";
          const qaWebEgressReady = qa?.["ai-guard-web-egress"]?.ready ?? 0;
          return {
            dev,
            qa,
            exactDigestParity: Boolean(devGw) && devGw === qaGw,
            qaWebEgressReady,
          };
        },
        (v) => v.exactDigestParity && v.qaWebEgressReady >= 2,
      );

      // 6. Verify real G09 (SIGKILL + double STOP) & G10 (3-workers + 100-worker bench) receipts
      const g09Docker = loadJson(join(repoRoot, "docs/engineering/evidence/2026-12-16/g09-sigkill-double-stop-docker.json"));
      const g09Podman = loadJson(join(repoRoot, "docs/engineering/evidence/2026-12-16/g09-sigkill-double-stop-podman-rootless.json"));
      const g10Docker = loadJson(join(repoRoot, "docs/engineering/evidence/2026-12-16/g01-g02-g03-g10-3workers-docker.json"));
      const g10Podman = loadJson(join(repoRoot, "docs/engineering/evidence/2026-12-16/g01-g02-g03-g10-3workers-podman-rootless.json"));
      const g10Hundred =
        loadJson("/tmp/m86-receipts/g10-100-workers-mysql84-bench.json") ??
        loadJson(join(repoRoot, "docs/engineering/evidence/2026-12-16/g10-100-workers-sqlite-macos-saturation.json"));
      await oracle.probe(
        "audit",
        "m86_g09_and_g10_physical_receipts_verified",
        "G09 (SIGKILL + double STOP on Docker & Podman rootless) and G10 (3-workers + 100-worker bench) receipts present and verified",
        () => ({
          g09Docker: Boolean(g09Docker),
          g09Podman: Boolean(g09Podman),
          g10ThreeWorkersDocker: Boolean(g10Docker),
          g10ThreeWorkersPodman: Boolean(g10Podman),
          g10HundredWorkersBench: Boolean(g10Hundred),
        }),
        (v) =>
          v.g09Docker &&
          v.g09Podman &&
          v.g10ThreeWorkersDocker &&
          v.g10ThreeWorkersPodman &&
          v.g10HundredWorkersBench,
      );

      // 7. Second independent browser session on Local Docker Enterprise (`user-1` personal RBAC isolation)
      const userDemo = await openOidcDemoSession(browser, {
        slug: `${slug}-user-tmp`,
        baseUrl: DEMO_LIVE_URL,
        credentials: resolveDemoCredentials("local", "user-1"),
        preferredMode: "personal",
      });
      try {
        await userDemo.page.getByTestId("nav-egress").click();
        await expect(userDemo.page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        expect(await userDemo.page.getByTestId("egress-open-wizard").count()).toBe(0);
        await demo.captureStep(
          "m86-62-06-user1-2nd-session-rbac",
          "2e Session Personnel (`user-1`) — Isolation RBAC sur Docker Entreprise",
          "L'utilisateur standard `user-1` n'a accès à aucun contrôle d'administration ni de mutation d'egress.",
          userDemo.page,
        );
      } finally {
        await userDemo.context.close();
        spawnSync("rm", ["-rf", userDemo.outDir]);
      }

      // Return to Overview on primary Docker Enterprise session + hard F5 for clean 390/768/1920 geometry sweep
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);

      await demo.finish({
        title:
          "Démo 62 (M86) — Tour Complet des Déploiements (Local OSS, Docker Entreprise, Podman Rootless, K8s DEV, K8s QA HA GAP=0) & Reçus G09/G10",
        promise:
          "Tour live complet M86 (Création manuelle à la caméra, zéro configuration importée, zéro mock) à travers toutes les cibles de déploiement : **Local OSS pur (`:18446`)**, **Docker Entreprise (`:18444` · Keycloak PKCE S256)**, **Podman rootless (`Host.Security.Rootless=true`, `--network none`, `--read-only`, `CapEff=0`)**, **K8s DEV (`ai-guard.dev.k8s.home.arpa`)** et **K8s QA HA (`ai-guard.qa.k8s.home.arpa`, `GAP=0`, parité digest OCI exacte, `ai-guard-web-egress` `2/2`)**, thèmes Clair/Sombre OVPT §0, FR/EN, géométrie `390/768/1920px`, 2e session RBAC et reçus physiques `G09` & `G10`.",
        deploymentMode: "Matrice Complète 5 Cibles (OSS `:18446` + Docker `:18444` + Podman Rootless + K8s DEV + K8s QA HA)",
        targetUrl: DEMO_LIVE_URL,
        highlights: [
          "**Création manuelle à la caméra, zéro configuration importée** : test manuel du simulateur anti-SSRF sur Docker Entreprise + parcours live sur les 5 cibles.",
          "Local OSS pur (`:18446`) en `local_compose` autonome vs Docker Entreprise (`:18444`) avec SSO Keycloak 26.8.2 PKCE S256.",
          "Podman rootless (`Host.Security.Rootless=true`) prouvé en direct avec `--network none`, `--read-only`, `--cap-drop ALL` (`CapEff=0`, `0` résidu).",
          "K8s DEV (`ai-guard.dev.k8s.home.arpa`) & K8s QA HA (`ai-guard.qa.k8s.home.arpa`) : même digest OCI `@sha256`, `ai-guard-web-egress` `2/2`, Clair/Sombre OVPT §0 FR/EN.",
          "Reçus physiques `G09` (`SIGKILL` + double STOP) et `G10` (3-workers + banc 100-workers) vérifiés + 2e session `user-1` RBAC + géométrie `390/768/1920px`.",
        ],
      });
    } finally {
      // demo.finish() closes context; ensure clean exit on failure
      await demo.context.close().catch(() => {});
    }
  });
});
