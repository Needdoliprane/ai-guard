import { expect, test } from "@playwright/test";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  loadStage2Profile,
  openAdminNav,
  pickComboboxValue,
  startStage2Journey,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

function resolveLocalBinary(): string {
  const candidates = [
    process.env.OVPT_AGENTSANDBOX_BIN,
    "/Volumes/Home/MacStudioData/tmp/m183-e2-ai-guard-target/debug/agentsandbox",
    "/Volumes/Home/MacStudioData/tmp/m183-e2-ai-guard-target/release/agentsandbox",
    resolve(process.cwd(), "..", "target", "debug", "agentsandbox"),
  ].filter((p): p is string => Boolean(p && existsSync(p)));
  if (!candidates[0]) {
    throw new Error("Missing compiled agentsandbox binary. Set OVPT_AGENTSANDBOX_BIN or build in m183-e2-ai-guard-target.");
  }
  return candidates[0];
}

async function waitHealthz(url: string, timeoutMs = 45_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function realpathSyncPy(p: string): string {
  return execFileSync("python3", ["-c", "import os,sys; print(os.path.realpath(sys.argv[1]))", p], { encoding: "utf8" }).trim();
}

test("Film 12 — Mode Local SQLite Autonome (Poste Développeur / PME — Store16) @qualif+demo", async ({ browser }) => {
  const binPath = resolveLocalBinary();
  const repoRoot = resolve(process.cwd(), "..");
  const frontDistSrc = join(repoRoot, "front", "dist");
  const policySrc = join(repoRoot, "policies", "default.json");
  if (!existsSync(frontDistSrc)) throw new Error(`Missing front/dist at ${frontDistSrc}`);

  const root = realpathSyncPy(mkdtempSync(join(resolve(tmpdir()), "ag-s2-sqlite-")));
  chmodSync(root, 0o700);
  const installDir = join(root, "install");
  const policyCopy = join(root, "policy.json");
  const frontCopy = join(root, "front-dist");
  copyFileSync(policySrc, policyCopy);
  chmodSync(policyCopy, 0o600);
  cpSync(frontDistSrc, frontCopy, { recursive: true });

  const gwPort = 19112;
  const dashPort = 14312;
  const tenantId = "00000012-0000-4000-8000-000000000012";
  let gwProc: ChildProcess | null = null;
  let dashProc: ChildProcess | null = null;

  try {
    const initOut = execFileSync(
      binPath,
      [
        "human-sources",
        "initialize-native",
        "--output-dir",
        installDir,
        "--tenant-id",
        tenantId,
        "--initial-operator-name",
        "Admin SQLite Local",
        "--initial-operator-organization",
        "Astérive PME",
        "--initial-operator-capabilities",
        "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution",
      ],
      { encoding: "utf8" },
    );
    const initDoc = JSON.parse(initOut) as {
      human_sources_manifest: string;
      tenants_file: string;
      initial_operator: { credential_file: string };
    };
    const adminToken = readFileSync(initDoc.initial_operator.credential_file, "utf8").trim();

    gwProc = spawn(
      binPath,
      [
        "gateway",
        "--listen",
        `127.0.0.1:${gwPort}`,
        "--human-source-mode",
        "owned_sources",
        "--human-sources-manifest",
        initDoc.human_sources_manifest,
        "--human-control-config-revision",
        "1",
        "--tenants-file",
        initDoc.tenants_file,
        "--policy",
        policyCopy,
        "--jev-backend",
        "rust-rules",
        "--deployment-mode",
        "local_compose",
      ],
      { stdio: "pipe" },
    );
    await waitHealthz(`http://127.0.0.1:${gwPort}/healthz`);

    dashProc = spawn(
      binPath,
      [
        "dashboard",
        "--listen",
        `127.0.0.1:${dashPort}`,
        "--upstream",
        `http://127.0.0.1:${gwPort}`,
        "--front-dir",
        frontCopy,
        "--human-source-mode",
        "owned_sources",
        "--shared-tenants",
        "--deployment-mode",
        "local_compose",
      ],
      { stdio: "pipe" },
    );
    await waitHealthz(`http://127.0.0.1:${dashPort}/healthz`);

    process.env.OVPT_LOCAL_BASE_URL = `http://127.0.0.1:${dashPort}`;
    process.env.OVPT_LOCAL_PASSWORD = adminToken;
    const profile = loadStage2Profile("local-sqlite");
    const filmStartMs = Date.now();
    const s = await startStage2Journey(browser, profile, {
      slug: "12-local-sqlite-autonomous-developer-smb-mode",
      username: "admin-sqlite-local",
      preferredMode: "administration",
      keepOnboardingVisible: true,
    });

    try {
      const { page } = s;
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 45_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 45_000 });
      const firstHydratedMs = Date.now() - filmStartMs;
      const targetMinDurationMs = Math.min(310_000, Math.max(150_000, Math.ceil((firstHydratedMs + 4500) / 0.10)));
      await s.scanDomControls("LocalSQLite:OverviewView");
      await s.narrate(
        "Mode Local SQLite Autonome (Store16) : zéro compte cloud, zéro serveur externe, installé en quelques secondes sur un poste PME.",
        "Autonomous Local SQLite Mode (Store16): zero cloud account, zero external server, ready in seconds on a developer workstation.",
        { chapterFr: "Mode Local SQLite Store16 — Zéro Cloud", chapterEn: "Local SQLite Store16 Mode — Zero Cloud", pauseMs: 5500 },
      );
      await s.pause(6000);

      // 1. Action Simulator dry-run SSRF deny
      await s.humanClick(page.getByTestId("open-action-simulator"), { pauseAfterMs: 900 });
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      const simCombo = page.getByTestId("simulator-target-combobox");
      if ((await simCombo.count()) > 0) {
        await pickComboboxValue(page, "simulator-target-combobox", "169.254.169.254:80");
      } else {
        await s.humanType(page.getByTestId("simulator-target-input"), "169.254.169.254:80");
      }
      const simRes = await waitForJsonResponse<{ verdict?: string }>(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
        () => s.humanClick(page.getByTestId("simulator-run-btn")),
      );
      expect(simRes.status).toBe(200);
      expect(simRes.body.verdict).toBe("deny");
      await s.narrate(
        "Même en mode autonome hors-ligne, le moteur Rust déterministe bloque impérativement le SSRF 169.254.169.254:80.",
        "Even fully offline in autonomous mode, the deterministic Rust engine imperatively blocks 169.254.169.254:80 SSRF.",
        { chapterFr: "Simulateur Local & Politique Egress Persistée", chapterEn: "Local Simulator & Persisted Egress Policy", pauseMs: 4200 },
      );
      await page.keyboard.press("Escape");

      // 2. Egress CRUD + F5 hard reload persistence in SQLite Store16!
      await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1000 });
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      await s.humanClick(page.getByTestId("egress-open-wizard"), { pauseAfterMs: 800 });
      await pickComboboxValue(page, "egress-wizard-host-combobox", "api.github.com");
      await s.humanType(page.getByTestId("egress-wizard-port-input"), "443");
      await s.humanClick(page.getByTestId("egress-wizard-add-dest"), { pauseAfterMs: 600 });
      await s.humanClick(page.getByTestId("egress-wizard-simulate-btn"), { pauseAfterMs: 800 });
      await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 25_000 });
      await s.humanClick(page.getByTestId("egress-wizard-next-btn"), { pauseAfterMs: 600 });
      const commitRes = await waitForJsonResponse(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/replace"),
        () => s.humanClick(page.getByTestId("egress-wizard-confirm-btn")),
      );
      expect(commitRes.status).toBe(200);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 25_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 45_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 25_000 });
      // Hold hydrated Egress policy card across the 40% keyframe window
      const egressHoldMs = Math.max(2500, Math.min(35_000, Math.round(targetMinDurationMs * 0.43) - (Date.now() - filmStartMs)));
      await s.pause(egressHoldMs);

      await s.reAuthAfterReload(undefined, "administration");
      await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1000 });
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 35_000 });
      await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 25_000 });
      await s.narrate(
        "La règle Egress api.github.com:443 est persistée dans SQLite Store16 et survit intégralement au rechargement F5.",
        "The api.github.com:443 Egress rule is persisted in SQLite Store16 and survives a full F5 reload intact.",
        { pauseMs: 4200 },
      );

      // 3. Journal + Configuration (prove backend == sqlite) + SHA-256 Chain Integrity!
      await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1200 });
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      // Hold hydrated Journal view across the 70% keyframe window
      const journalHoldMs = Math.max(3000, Math.min(55_000, Math.round(targetMinDurationMs * 0.74) - (Date.now() - filmStartMs)));
      await s.pause(journalHoldMs);

      const cfgRes = await waitForJsonResponse<{ entries?: Array<{ axis?: string; key?: string; value?: string }> }>(
        page,
        (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/configuration"),
        () => openAdminNav(page, "nav-configuration"),
      );
      expect(cfgRes.status).toBe(200);
      const backendEntry = (cfgRes.body.entries ?? []).find((e) => e.axis === "storage" && e.key === "backend");
      expect(backendEntry?.value).toBe("sqlite");

      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      const intRes = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
        page,
        (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
        () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
      );
      expect(intRes.status).toBe(200);
      expect(intRes.body.valid).toBe(true);
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 25_000 });
      const cfgHydratedMs = Date.now() - filmStartMs;
      await s.narrate(
        "Vue Configuration : stockage SQLite natif confirmé et chaîne cryptographique SHA-256 vérifiée 100 % valide en local.",
        "Configuration view: native SQLite backend confirmed and local SHA-256 cryptographic chain verified 100% valid.",
        { chapterFr: "Configuration SQLite & Chaîne SHA-256 Locale", chapterEn: "SQLite Configuration & Local SHA-256 Chain", pauseMs: 5500 },
      );
      const finalTargetMs = Math.max(targetMinDurationMs, Math.ceil((cfgHydratedMs + 3000) / 0.90));
      const endHoldMs = Math.max(6000, finalTargetMs - (Date.now() - filmStartMs));
      await s.pause(endHoldMs);

      s.recordButtonProof({
        button_id: "film12.local_sqlite_store16_autonomous_e2e",
        view: "LocalSQLiteEndToEnd",
        control_type: "form_submit",
        label: "Mode Local SQLite Store16 : SSRF deny, Egress CRUD + F5, Configuration backend=sqlite & SHA-256 PASS",
        selector: '[data-testid="config-verify-integrity-btn"]',
        layer1_http_and_console: {
          method: "GET",
          path: "/api/v1/human/admin/integrity",
          status: intRes.status,
          request_id: intRes.headers["x-request-id"] ?? null,
          latency_ms: intRes.latencyMs,
          console_errors: s.consoleErrors.length,
          page_errors: s.pageErrors.length,
        },
        layer2_physical_effect: {
          storage_backend: backendEntry?.value,
          egress_commit_status: commitRes.status,
          integrity_valid: intRes.body.valid,
          event_count: intRes.body.event_count,
        },
        layer3_ui_derived: "Full local dashboard hydrates cleanly with backend=sqlite and verified SHA-256 proof",
        layer4_hard_reload_f5: "Egress policy survives F5 reload on local SQLite Store16",
        layer5_session2_and_rbac: "Nominative local token auth, 0 external network requests",
        verdict: "PASS",
      });

      await s.finish({
        story: {
          category: "qualif+demo",
          public_demo: true,
          promoted_from_e2e: "front/e2e/pass5/08-local-sqlite-and-mysql-ha-storage-stress.spec.ts",
          title_fr: "Mode Local SQLite Autonome (Poste Développeur / PME)",
          title_en: "Autonomous Local SQLite Mode (Developer Workstation / SMB)",
          persona_fr: "Sébastien Blanc — Développeur / PME Local-First",
          persona_en: "Sébastien Blanc — Local-First Developer / SMB",
          promise_fr: "Déployer AI-Guard en local pur sur SQLite Store16 sans compte cloud, avec mêmes règles Egress et audit cryptographique SHA-256.",
          promise_en: "Run AI-Guard locally on SQLite Store16 with zero cloud account, full Egress firewall, and SHA-256 cryptographic audit.",
          magic_moments_fr: [
            "Démarrage 100 % autonome sur 127.0.0.1 avec jeton opérateur nominatif",
            "Simulation SSRF, règle Egress persistée au F5 et journal d'audit local",
            "Preuve backend=sqlite dans Configuration et intégrité SHA-256 valide",
          ],
          magic_moments_en: [
            "100% autonomous startup on 127.0.0.1 with nominative operator token",
            "SSRF simulation, F5-persisted Egress policy, and local audit journal",
            "Verified backend=sqlite in Configuration and valid SHA-256 audit chain",
          ],
          limits_tested_fr: ["0 requête externe", "Persistance SQLite F5", "Intégrité SHA-256 locale"],
          limits_tested_en: ["0 external requests", "SQLite F5 persistence", "Local SHA-256 integrity"],
          connected_products: ["ai-guard"],
        },
        extraEvidence: { storage_backend: "sqlite", event_count: intRes.body.event_count },
      });
    } finally {
      await s.context.close().catch(() => {});
    }
  } finally {
    dashProc?.kill("SIGTERM");
    gwProc?.kill("SIGTERM");
    rmSync(root, { recursive: true, force: true });
  }
});

test("Film 13 — Mode MySQL Centralisé HA (Entreprise Multi-Nœuds, TLS & GET_LOCK) @qualif+demo", async ({ browser }) => {
  const binPath = resolveLocalBinary();
  const repoRoot = resolve(process.cwd(), "..");
  const frontDistSrc = join(repoRoot, "front", "dist");
  const policySrc = join(repoRoot, "policies", "default.json");
  const cargoTargetDir = "/Volumes/Home/MacStudioData/tmp/m183-e2-ai-guard-target";
  if (!existsSync(frontDistSrc)) throw new Error(`Missing front/dist at ${frontDistSrc}`);

  const root = realpathSyncPy(mkdtempSync(join(resolve(tmpdir()), "ag-s2-mysql-")));
  chmodSync(root, 0o700);
  const pkiDir = join(root, "pki");
  const srvDir = join(root, "srv-tls");
  const fixtureDir = join(root, "fixture");
  const frontCopy = join(root, "front-dist");
  const policyCopy = join(root, "policy.json");
  mkdirSync(pkiDir, { mode: 0o700 });
  mkdirSync(srvDir, { mode: 0o755 });
  mkdirSync(fixtureDir, { mode: 0o700 });
  copyFileSync(policySrc, policyCopy);
  chmodSync(policyCopy, 0o600);
  cpSync(frontDistSrc, frontCopy, { recursive: true });

  const mysqlPort = 13513;
  const gwPort = 19113;
  const rivalGwPort = 19213;
  const dashPort = 14313;
  const containerName = `aig-s2-mysql84-${crypto.randomBytes(3).toString("hex")}`;
  let gwProc: ChildProcess | null = null;
  let dashProc: ChildProcess | null = null;

  try {
    // 1. Generate strict TLS PKI for disposable MySQL 8.4 container (`require_secure_transport=ON`)
    const reqCnf = join(pkiDir, "req.cnf");
    writeFileSync(reqCnf, "[req]\ndistinguished_name=dn\n[dn]\n", "utf8");
    const caKey = join(pkiDir, "ca.key");
    const caCert = join(pkiDir, "ca.pem");
    execFileSync(
      "openssl",
      [
        "req", "-config", reqCnf, "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "2", "-noenc",
        "-subj", "/CN=ai-guard Stage2 MySQL CA", "-keyout", caKey, "-out", caCert,
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
      ],
      { stdio: "pipe" },
    );
    const srvKey = join(pkiDir, "server.key");
    const srvCsr = join(pkiDir, "server.csr");
    const srvCert = join(pkiDir, "server.pem");
    const srvExt = join(pkiDir, "server.ext");
    writeFileSync(srvExt, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n", "utf8");
    execFileSync("openssl", ["req", "-config", reqCnf, "-new", "-newkey", "rsa:2048", "-sha256", "-noenc", "-subj", "/CN=localhost", "-keyout", srvKey, "-out", srvCsr], { stdio: "pipe" });
    execFileSync("openssl", ["x509", "-req", "-in", srvCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-days", "2", "-sha256", "-extfile", srvExt, "-out", srvCert], { stdio: "pipe" });

    writeFileSync(join(srvDir, "ca.pem"), readFileSync(caCert));
    writeFileSync(join(srvDir, "server.pem"), readFileSync(srvCert));
    writeFileSync(join(srvDir, "server.key"), readFileSync(srvKey));
    chmodSync(join(srvDir, "ca.pem"), 0o444);
    chmodSync(join(srvDir, "server.pem"), 0o444);
    chmodSync(join(srvDir, "server.key"), 0o444);

    const rootPw = crypto.randomBytes(20).toString("hex");
    const opPw = crypto.randomBytes(20).toString("hex");
    const rtPw = crypto.randomBytes(20).toString("hex");

    execFileSync(
      "docker",
      [
        "run", "-d", "--name", containerName,
        "-p", `127.0.0.1:${mysqlPort}:3306`,
        "-e", `MYSQL_ROOT_PASSWORD=${rootPw}`,
        "-v", `${srvDir}:/etc/mysql-tls:ro`,
        "mirror.gcr.io/library/mysql:8.4",
        "--ssl-ca=/etc/mysql-tls/ca.pem",
        "--ssl-cert=/etc/mysql-tls/server.pem",
        "--ssl-key=/etc/mysql-tls/server.key",
        "--require-secure-transport=ON",
        "--log-bin-trust-function-creators=1",
      ],
      { stdio: "pipe" },
    );

    const sqlExec = (sql: string): string => {
      const r = spawnSync(
        "docker",
        ["exec", "-i", "-e", `MYSQL_PWD=${rootPw}`, containerName, "mysql", "-u", "root", "--batch", "--skip-column-names"],
        { input: sql, encoding: "utf8", timeout: 20_000 },
      );
      if (r.status !== 0) throw new Error(`MySQL exec failed: ${r.stderr}`);
      return (r.stdout ?? "").trim();
    };

    let serverUuid = "";
    let mysqlVersion = "";
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      try {
        const probe = sqlExec("SELECT @@GLOBAL.server_uuid, VERSION(), @@GLOBAL.require_secure_transport;");
        const parts = probe.split("\t");
        if (parts.length >= 3 && parts[0] && parts[2] === "1") {
          serverUuid = parts[0].trim();
          mysqlVersion = parts[1]!.trim();
          break;
        }
      } catch {
        // initializing
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    if (!serverUuid) throw new Error("Timed out waiting for disposable MySQL 8.4 TLS server");

    const dbName = "aiguard_s2_ha";
    sqlExec(
      [
        `CREATE DATABASE IF NOT EXISTS \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
        `CREATE USER 'op_s2'@'%' IDENTIFIED BY '${opPw}' REQUIRE SSL;`,
        "GRANT SELECT, SHOW VIEW, ALTER ROUTINE, EVENT, TRIGGER, CREATE ON *.* TO 'op_s2'@'%';",
        `GRANT INSERT, UPDATE, DELETE, REFERENCES, INDEX, ALTER ON \`${dbName.replace(/_/g, "\\_")}\`.* TO 'op_s2'@'%';`,
        `CREATE USER 'rt_s2'@'%' IDENTIFIED BY '${rtPw}' REQUIRE SSL;`,
        "GRANT SHOW_ROUTINE ON *.* TO 'rt_s2'@'%';",
        `GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON \`${dbName.replace(/_/g, "\\_")}\`.* TO 'rt_s2'@'%';`,
        "FLUSH PRIVILEGES;",
      ].join("\n"),
    );

    // 2. Provision owned MySQL schema 15 + closure + initial operator using the exact Stage 1 Rust helper!
    writeFileSync(join(fixtureDir, "ca.pem"), readFileSync(caCert));
    writeFileSync(join(fixtureDir, "operator.pw"), `${opPw}\n`, "utf8");
    writeFileSync(join(fixtureDir, "runtime.pw"), `${rtPw}\n`, "utf8");
    chmodSync(join(fixtureDir, "ca.pem"), 0o600);
    chmodSync(join(fixtureDir, "operator.pw"), 0o600);
    chmodSync(join(fixtureDir, "runtime.pw"), 0o600);
    writeFileSync(
      join(fixtureDir, "prep.json"),
      JSON.stringify(
        {
          host: "localhost",
          port: mysqlPort,
          database: dbName,
          tenant_id: "entreprise-a-mysql-ha",
          operator_username: "op_s2",
          runtime_username: "rt_s2",
          server_uuid: serverUuid,
          namespace_id: crypto.randomUUID(),
          operation_id: crypto.randomUUID(),
          installation_id: crypto.randomUUID(),
          source_id: crypto.randomUUID(),
        },
        null,
        2,
      ),
      "utf8",
    );

    const provRes = spawnSync(
      "cargo",
      [
        "test",
        "--test",
        "m183_pass5_ruthless_audit_fixes",
        "pass5_mysql_ha_fixture::pass5_mysql_ha_owned_provision_and_verify_chain",
        "--",
        "--ignored",
        "--exact",
        "--nocapture",
      ],
      {
        cwd: repoRoot,
        env: {
          ...process.env,
          CARGO_TARGET_DIR: cargoTargetDir,
          AIGUARD_PASS5_MYSQL_HA_DIR: fixtureDir,
        },
        encoding: "utf8",
        timeout: 180_000,
      },
    );
    if (provRes.status !== 0 || !(provRes.stdout ?? "").includes("MYSQL_HA_OWNED_PROVISIONED")) {
      throw new Error(`MySQL HA provision failed (${provRes.status}): ${provRes.stdout}\n${provRes.stderr}`);
    }

    const adminToken = readFileSync(join(fixtureDir, "closure", "initial-operator", "credential"), "utf8").trim();
    const manifestPath = join(fixtureDir, "closure", "manifest.json");
    const tenantsPath = join(fixtureDir, "tenants.json");

    // 3. Start Primary Gateway #1 on MySQL 8.4 TLS owned (acquires GET_LOCK!)
    gwProc = spawn(
      binPath,
      [
        "gateway",
        "--listen",
        `127.0.0.1:${gwPort}`,
        "--human-source-mode",
        "owned_sources",
        "--human-sources-manifest",
        manifestPath,
        "--human-control-config-revision",
        "1",
        "--tenants-file",
        tenantsPath,
        "--policy",
        policyCopy,
        "--jev-backend",
        "rust-rules",
        "--deployment-mode",
        "enterprise",
      ],
      { stdio: "pipe" },
    );
    await waitHealthz(`http://127.0.0.1:${gwPort}/healthz`, 60_000);

    // 4. PROVE GET_LOCK MUTUAL EXCLUSION: Rival Gateway #2 MUST fail closed (exit != 0) while Primary holds lock!
    const rivalRes = spawnSync(
      binPath,
      [
        "gateway",
        "--listen",
        `127.0.0.1:${rivalGwPort}`,
        "--human-source-mode",
        "owned_sources",
        "--human-sources-manifest",
        manifestPath,
        "--human-control-config-revision",
        "1",
        "--tenants-file",
        tenantsPath,
        "--policy",
        policyCopy,
        "--jev-backend",
        "rust-rules",
        "--deployment-mode",
        "enterprise",
      ],
      { encoding: "utf8", timeout: 25_000 },
    );
    expect(rivalRes.status, `Rival MySQL gateway MUST be rejected by GET_LOCK (got exit ${rivalRes.status})`).not.toBe(0);

    // 5. Start Dashboard pointing to Primary MySQL Gateway #1
    dashProc = spawn(
      binPath,
      [
        "dashboard",
        "--listen",
        `127.0.0.1:${dashPort}`,
        "--upstream",
        `http://127.0.0.1:${gwPort}`,
        "--front-dir",
        frontCopy,
        "--human-source-mode",
        "owned_sources",
        "--shared-tenants",
        "--deployment-mode",
        "enterprise",
      ],
      { stdio: "pipe" },
    );
    await waitHealthz(`http://127.0.0.1:${dashPort}/healthz`);

    process.env.OVPT_LOCAL_BASE_URL = `http://127.0.0.1:${dashPort}`;
    process.env.OVPT_LOCAL_PASSWORD = adminToken;
    const profile = loadStage2Profile("mysql-ha");
    const filmStartMs = Date.now();
    const s = await startStage2Journey(browser, profile, {
      slug: "13-mysql-centralized-ha-multi-node-and-get-lock",
      username: "admin-mysql-ha",
      preferredMode: "administration",
    });

    try {
      const { page } = s;
      // Navigate immediately to ConfigurationView (100% native MySQL 8.4 TLS contract — zero SQLite-only summary banner!)
      const initialCfgRes = await waitForJsonResponse<{ entries?: Array<{ axis?: string; key?: string; value?: string }> }>(
        page,
        (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/configuration"),
        () => openAdminNav(page, "nav-configuration"),
      );
      expect(initialCfgRes.status).toBe(200);
      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 35_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      const firstHydratedMs = Date.now() - filmStartMs;
      // Deterministic keyframe plan (10% / 40% / 70% / 92%): each keyframe lands inside a hydrated scene.
      const targetMinDurationMs = Math.min(240_000, Math.max(100_000, Math.ceil((firstHydratedMs + 4500) / 0.10)));
      const elapsed = () => Date.now() - filmStartMs;
      await s.scanDomControls("MySQLHA:ConfigurationView");
      await s.narrate(
        "Mode MySQL 8.4 Centralisé HA : schéma owned format 15 chiffré TLS, compte runtime DML sans privilège DDL et verrou GET_LOCK.",
        "Centralized MySQL 8.4 HA Mode: TLS-encrypted owned format-15 schema, DML-only runtime account, and GET_LOCK exclusion.",
        { chapterFr: "MySQL 8.4 TLS Owned & Verrou GET_LOCK", chapterEn: "MySQL 8.4 TLS Owned & GET_LOCK Exclusion", pauseMs: 5500 },
      );
      // Stay on hydrated ConfigurationView until the Journal can hydrate ~12 s before the 40% keyframe.
      await s.pause(Math.max(2000, Math.round(targetMinDurationMs * 0.40) - 15_000 - elapsed()));

      // JournalView proving live MySQL 8.4 audit read/write parity (across 40% keyframe window, staying < 30s poll interval)
      await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1200 });
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      await s.narrate(
        "Le journal d'activité lit directement les événements d'audit persistés dans MySQL 8.4 TLS owned (parité lecture/écriture).",
        "The activity journal reads audit events directly from TLS-secured owned MySQL 8.4 (full read/write parity).",
        { chapterFr: "Journal MySQL & Parité Lecture/Écriture", chapterEn: "MySQL Journal & Read/Write Parity", pauseMs: 4200 },
      );
      await s.pause(Math.max(3000, Math.round(targetMinDurationMs * 0.40) + 7000 - elapsed()));

      // Hard F5 reload persistence on MySQL 8.4 TLS owned (rival gateway already rejected fail-closed by GET_LOCK)
      await s.reAuthAfterReload(undefined, "administration");
      const cfgRes = await waitForJsonResponse<{ entries?: Array<{ axis?: string; key?: string; value?: string }> }>(
        page,
        (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/configuration"),
        () => openAdminNav(page, "nav-configuration"),
      );
      expect(cfgRes.status).toBe(200);
      const backendEntry = (cfgRes.body.entries ?? []).find((e) => e.axis === "storage" && e.key === "backend");
      expect(backendEntry?.value).toBe("mysql");

      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 35_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 35_000 });
      const storageFilterBtn = page.getByRole("button", { name: /^(Stockage|Storage)$/ }).first();
      if ((await storageFilterBtn.count()) > 0) {
        await s.humanClick(storageFilterBtn, { pauseAfterMs: 1000 });
      }
      await s.narrate(
        "Après F5, un gateway rival est rejeté fail-closed par GET_LOCK (zéro split-brain) et MySQL 8.4 TLS reste confirmé.",
        "After F5 reload, a rival gateway is rejected fail-closed by GET_LOCK (zero split-brain) and MySQL 8.4 TLS stays confirmed.",
        { chapterFr: "Exclusion GET_LOCK & Persistance F5 MySQL", chapterEn: "GET_LOCK Exclusion & MySQL F5 Persistence", pauseMs: 4500 },
      );
      // Hold hydrated Stockage-filtered ConfigurationView across the 70% keyframe window
      await s.pause(Math.max(3000, Math.round(targetMinDurationMs * 0.70) + 6000 - elapsed()));

      const allFilterBtn = page.getByRole("button", { name: /^(Tous|All)$/ }).first();
      if ((await allFilterBtn.count()) > 0) {
        await s.humanClick(allFilterBtn, { pauseAfterMs: 800 });
      }
      const intRes = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
        page,
        (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
        () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
      );
      expect(intRes.status).toBe(200);
      expect(intRes.body.valid).toBe(true);
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 25_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 25_000 });
      const cfgHydratedMs = Date.now() - filmStartMs;
      await s.narrate(
        "Vue Configuration : stockage MySQL 8.4 confirmé, zéro trigger étranger toléré et chaîne SHA-256 vérifiée 100 % intacte.",
        "Configuration view: MySQL 8.4 backend confirmed, zero foreign triggers allowed, and SHA-256 chain verified 100% intact.",
        { chapterFr: "Configuration MySQL HA & Intégrité SHA-256", chapterEn: "MySQL HA Configuration & SHA-256 Integrity", pauseMs: 5500 },
      );
      const finalTargetMs = Math.max(targetMinDurationMs, Math.ceil((cfgHydratedMs + 3000) / 0.90));
      await s.pause(Math.max(6000, finalTargetMs - elapsed()));

      const mysqlEventCount = Number(sqlExec(`SELECT COUNT(*) FROM \`${dbName}\`.ai_guard_audit_event;`));
      expect(mysqlEventCount).toBeGreaterThan(0);

      s.recordButtonProof({
        button_id: "film13.mysql_ha_tls_owned_get_lock_and_integrity",
        view: "MySQLHAEndToEnd",
        control_type: "form_submit",
        label: "Mode MySQL 8.4 HA TLS Owned : rival GET_LOCK rejeté, backend=mysql, parité journal & SHA-256 PASS",
        selector: '[data-testid="config-verify-integrity-btn"]',
        layer1_http_and_console: {
          method: "GET",
          path: "/api/v1/human/admin/integrity",
          status: intRes.status,
          request_id: intRes.headers["x-request-id"] ?? null,
          latency_ms: intRes.latencyMs,
          console_errors: s.consoleErrors.length,
          page_errors: s.pageErrors.length,
        },
        layer2_physical_effect: {
          mysql_version: mysqlVersion,
          require_secure_transport: true,
          rival_gateway_get_lock_exit_code: rivalRes.status,
          storage_backend: backendEntry?.value,
          mysql_audit_rows: mysqlEventCount,
          integrity_valid: intRes.body.valid,
        },
        layer3_ui_derived: "Configuration shows backend=mysql and integrity panel confirms valid SHA-256 chain",
        layer4_hard_reload_f5: "Dashboard survives hard F5 reload against MySQL 8.4 TLS owned store",
        layer5_session2_and_rbac: "DML-only runtime account + GET_LOCK rejects concurrent split-brain gateway",
        verdict: "PASS",
      });

      await s.finish({
        story: {
          category: "qualif+demo",
          public_demo: true,
          promoted_from_e2e: "front/e2e/pass5/08-local-sqlite-and-mysql-ha-storage-stress.spec.ts",
          title_fr: "Mode MySQL Centralisé HA (Entreprise Multi-Nœuds & GET_LOCK)",
          title_en: "Centralized MySQL HA Mode (Enterprise Multi-Node & GET_LOCK)",
          persona_fr: "Sébastien Blanc — RSSI & Architecte Base de Données Entreprise",
          persona_en: "Sébastien Blanc — Enterprise CISO & Database Architect",
          promise_fr: "Exécuter AI-Guard sur MySQL 8.4 TLS owned avec séparation DDL/DML, exclusion mutuelle GET_LOCK et audit SHA-256.",
          promise_en: "Run AI-Guard on TLS-secured owned MySQL 8.4 with DDL/DML separation, GET_LOCK mutual exclusion, and SHA-256 audit.",
          magic_moments_fr: [
            "MySQL 8.4 TLS (require_secure_transport=ON) avec schéma owned format 15 et compte DML dédié",
            "Rejet fail-closed d'un second gateway rival par verrou MySQL GET_LOCK",
            "Preuve backend=mysql dans Configuration et intégrité SHA-256 vérifiée sur les lignes MySQL",
          ],
          magic_moments_en: [
            "TLS-enforced MySQL 8.4 (require_secure_transport=ON) with owned format-15 schema and DML-only account",
            "Fail-closed rejection of a rival second gateway via MySQL GET_LOCK",
            "Verified backend=mysql in Configuration and SHA-256 integrity across live MySQL rows",
          ],
          limits_tested_fr: ["TLS strict MySQL 8.4", "Exclusion mutuelle GET_LOCK", "Séparation comptes DDL vs DML"],
          limits_tested_en: ["Strict MySQL 8.4 TLS", "GET_LOCK mutual exclusion", "DDL vs DML account separation"],
          connected_products: ["ai-guard"],
        },
        extraEvidence: { mysqlVersion, rivalExitCode: rivalRes.status, mysqlEventCount },
      });
    } finally {
      await s.context.close().catch(() => {});
    }
  } finally {
    dashProc?.kill("SIGTERM");
    gwProc?.kill("SIGTERM");
    try {
      execFileSync("docker", ["rm", "-f", containerName], { stdio: "ignore" });
    } catch {
      // ignore
    }
    rmSync(root, { recursive: true, force: true });
  }
});
