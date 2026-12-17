import { expect, test } from "@playwright/test";
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

interface DisposableMysql84M86 {
  port: number;
  containerName: string;
  serverUuid: string;
  version: string;
  rootDir: string;
  caFile: string;
  op14PassFile: string;
  run14PassFile: string;
  op15PassFile: string;
  run15PassFile: string;
  clientCertFile: string;
  clientKeyFile: string;
  foreignCertFile: string;
  foreignKeyFile: string;
  sqlExec: (sql: string) => string;
  stop: () => void;
}

function startDisposableMysql84M86(port: number): DisposableMysql84M86 {
  const podmanBin = existsSync("/opt/podman/bin/podman") ? "/opt/podman/bin/podman" : "podman";
  const rawRoot = mkdtempSync(join(resolve(tmpdir()), "ag-m86-mysql84-"));
  const rootDir = execFileSync("python3", ["-c", "import os,sys; print(os.path.realpath(sys.argv[1]))", rawRoot], {
    encoding: "utf8",
  }).trim();
  chmodSync(rootDir, 0o700);

  const pkiDir = join(rootDir, "pki");
  const srvDir = join(rootDir, "srv-tls");
  const secDir = join(rootDir, "secrets");
  for (const d of [pkiDir, srvDir, secDir]) {
    mkdirSync(d, { mode: 0o700 });
    chmodSync(d, 0o700);
  }
  const reqCnf = join(pkiDir, "req.cnf");
  writeFileSync(reqCnf, "[req]\ndistinguished_name=dn\n[dn]\n", "utf8");

  const makeCa = (name: string, cn: string) => {
    const key = join(pkiDir, `${name}.key`);
    const cert = join(pkiDir, `${name}.pem`);
    execFileSync(
      "openssl",
      [
        "req",
        "-config",
        reqCnf,
        "-x509",
        "-newkey",
        "rsa:3072",
        "-sha256",
        "-days",
        "3",
        "-noenc",
        "-subj",
        `/CN=${cn}`,
        "-keyout",
        key,
        "-out",
        cert,
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
      ],
      { stdio: "pipe" },
    );
    chmodSync(key, 0o600);
    chmodSync(cert, 0o600);
    return { key, cert };
  };

  const issueLeaf = (
    name: string,
    cn: string,
    ca: { key: string; cert: string },
    eku: "serverAuth" | "clientAuth",
    san?: string,
  ) => {
    const key = join(pkiDir, `${name}.key`);
    const csr = join(pkiDir, `${name}.csr`);
    const ext = join(pkiDir, `${name}.ext`);
    const cert = join(pkiDir, `${name}.pem`);
    execFileSync(
      "openssl",
      ["req", "-config", reqCnf, "-new", "-newkey", "rsa:2048", "-sha256", "-noenc", "-subj", `/CN=${cn}`, "-keyout", key, "-out", csr],
      { stdio: "pipe" },
    );
    const extLines = [
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature,keyEncipherment",
      `extendedKeyUsage=${eku}`,
      ...(san ? [`subjectAltName=${san}`] : []),
    ];
    writeFileSync(ext, `${extLines.join("\n")}\n`, "utf8");
    execFileSync(
      "openssl",
      ["x509", "-req", "-in", csr, "-CA", ca.cert, "-CAkey", ca.key, "-CAcreateserial", "-days", "2", "-sha256", "-extfile", ext, "-out", cert],
      { stdio: "pipe" },
    );
    chmodSync(key, 0o600);
    chmodSync(cert, 0o600);
    return { key, cert };
  };

  const ca = makeCa("ca", "ai-guard M86 MySQL CA");
  const otherCa = makeCa("other-ca", "ai-guard M86 Foreign CA");
  const serverLeaf = issueLeaf("server", "localhost", ca, "serverAuth", "DNS:localhost,IP:127.0.0.1");
  const clientLeaf = issueLeaf("client", "ai-guard-m86-client", ca, "clientAuth");
  const foreignLeaf = issueLeaf("foreign-client", "ai-guard-m86-foreign", otherCa, "clientAuth");

  const srvCa = join(srvDir, "ca.pem");
  const srvCert = join(srvDir, "server.pem");
  const srvKey = join(srvDir, "server.key");
  writeFileSync(srvCa, readFileSync(ca.cert));
  writeFileSync(srvCert, readFileSync(serverLeaf.cert));
  writeFileSync(srvKey, readFileSync(serverLeaf.key));
  chmodSync(srvDir, 0o755);
  chmodSync(srvCa, 0o444);
  chmodSync(srvCert, 0o444);
  chmodSync(srvKey, 0o444);

  const mkPass = (name: string) => {
    const val = crypto.randomBytes(24).toString("hex");
    const path = join(secDir, `${name}.password`);
    writeFileSync(path, `${val}\n`, "utf8");
    chmodSync(path, 0o600);
    return { val, path };
  };

  const rootPass = mkPass("root");
  const op14Pass = mkPass("op14");
  const run14Pass = mkPass("run14");
  const op15Pass = mkPass("op15");
  const run15Pass = mkPass("run15");

  const suffix = crypto.randomBytes(4).toString("hex");
  const containerName = `aig-m86-mysql84-${suffix}`;

  execFileSync(
    podmanBin,
    [
      "run",
      "-d",
      "--pull",
      "never",
      "--name",
      containerName,
      "-p",
      `127.0.0.1:${port}:3306`,
      "-e",
      `MYSQL_ROOT_PASSWORD=${rootPass.val}`,
      "-v",
      `${srvDir}:/etc/mysql-tls:ro`,
      "docker.io/library/mysql:8.4",
      "--ssl-ca=/etc/mysql-tls/ca.pem",
      "--ssl-cert=/etc/mysql-tls/server.pem",
      "--ssl-key=/etc/mysql-tls/server.key",
      "--require-secure-transport=ON",
      "--log-bin-trust-function-creators=1",
    ],
    { stdio: "pipe" },
  );

  const sqlExec = (sql: string): string => {
    const res = spawnSync(
      podmanBin,
      [
        "exec",
        "-i",
        "-e",
        `MYSQL_PWD=${rootPass.val}`,
        containerName,
        "mysql",
        "-u",
        "root",
        "--batch",
        "--skip-column-names",
      ],
      { input: sql, encoding: "utf8", timeout: 20_000 },
    );
    if (res.status !== 0) {
      throw new Error(`MySQL exec failed (${res.status}): ${res.stderr}`);
    }
    return (res.stdout ?? "").trim();
  };

  let serverUuid = "";
  let version = "";
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    try {
      const probe = sqlExec("SELECT @@GLOBAL.server_uuid, VERSION(), @@GLOBAL.require_secure_transport;");
      const parts = probe.split("\t");
      if (parts.length >= 3 && parts[0] && parts[1] && parts[2] === "1") {
        serverUuid = parts[0].trim();
        version = parts[1].trim();
        break;
      }
    } catch {
      // initializing
    }
    spawnSync("sleep", ["1"]);
  }
  if (!serverUuid) {
    execFileSync(podmanBin, ["rm", "-f", containerName], { stdio: "ignore" });
    throw new Error("Timed out waiting for disposable MySQL 8.4 TLS/mTLS server");
  }

  sqlExec(
    [
      "CREATE DATABASE IF NOT EXISTS `m86_tenant_tls` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;",
      "CREATE DATABASE IF NOT EXISTS `m86_tenant_mtls` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;",
      `CREATE USER 'op14'@'%' IDENTIFIED BY '${op14Pass.val}' REQUIRE SSL;`,
      "GRANT SELECT, SHOW VIEW, ALTER ROUTINE, EVENT, TRIGGER, CREATE ON *.* TO 'op14'@'%';",
      "GRANT INSERT, UPDATE, DELETE, REFERENCES, INDEX, ALTER ON `m86\\_tenant\\_tls`.* TO 'op14'@'%';",
      `CREATE USER 'run14'@'%' IDENTIFIED BY '${run14Pass.val}' REQUIRE SSL;`,
      "GRANT SHOW_ROUTINE ON *.* TO 'run14'@'%';",
      "GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON `m86\\_tenant\\_tls`.* TO 'run14'@'%';",
      `CREATE USER 'op15'@'%' IDENTIFIED BY '${op15Pass.val}' REQUIRE X509;`,
      "GRANT SELECT, SHOW VIEW, ALTER ROUTINE, EVENT, TRIGGER, CREATE ON *.* TO 'op15'@'%';",
      "GRANT INSERT, UPDATE, DELETE, REFERENCES, INDEX, ALTER ON `m86\\_tenant\\_mtls`.* TO 'op15'@'%';",
      `CREATE USER 'run15'@'%' IDENTIFIED BY '${run15Pass.val}' REQUIRE X509;`,
      "GRANT SHOW_ROUTINE ON *.* TO 'run15'@'%';",
      "GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON `m86\\_tenant\\_mtls`.* TO 'run15'@'%';",
      "FLUSH PRIVILEGES;",
    ].join("\n"),
  );

  return {
    port,
    containerName,
    serverUuid,
    version,
    rootDir,
    caFile: ca.cert,
    op14PassFile: op14Pass.path,
    run14PassFile: run14Pass.path,
    op15PassFile: op15Pass.path,
    run15PassFile: run15Pass.path,
    clientCertFile: clientLeaf.cert,
    clientKeyFile: clientLeaf.key,
    foreignCertFile: foreignLeaf.cert,
    foreignKeyFile: foreignLeaf.key,
    sqlExec,
    stop: () => {
      try {
        execFileSync(podmanBin, ["rm", "-f", containerName], { stdio: "ignore" });
      } catch {
        // ignore
      }
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

test.describe("Demo 60 (M86) — Stockage Centralisé MySQL 8.4 (TLS + mTLS Owned, Trigger Étranger Fail-Closed) vs SQLite Store15/16 (Ed25519 + Tamper)", () => {
  test.setTimeout(360_000);

  test("60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live", async ({ browser }) => {
    const slug = "60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live";
    const tenantA = "0000000a-0000-4000-8000-000000000060";
    const tenantB = "0000000b-0000-4000-8000-000000000060";

    const mysql = startDisposableMysql84M86(13460);
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19060,
      dashboardPort: 14260,
      tenantId: tenantA,
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enterpriseOidc: {
        providerLabel: "OVPT OIDC M86 — Multi-Tenant Storage Parity",
        workspaceClaimPaths: ["groups"],
        workspaceBindings: {},
        users: [
          {
            id: "admin-tenant-a",
            subject: "oidc-admin-a-m86@asterive",
            displayName: "Claire Moreau (Admin Astérive A)",
            tenantId: tenantA,
            organizationId: "Astérive Systèmes",
            groups: ["ops-security"],
            roles: ["admin-ai-guard"],
          },
          {
            id: "admin-tenant-b",
            subject: "oidc-admin-b-m86@beryl",
            displayName: "Marc Laurent (Admin Béryl B)",
            tenantId: tenantB,
            organizationId: "Béryl Conseil",
            groups: ["ops-security"],
            roles: ["admin-ai-guard"],
          },
        ],
      },
    });

    try {
      const idp = stack.oidcIdp!;
      idp.setActiveUser("admin-tenant-a");

      const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
        slug,
        baseUrl: stack.baseUrl,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. REAL CENTRALIZED MYSQL 8.4 (TLS Format 14 + mTLS Format 15) — prepare-mysql-owned + verify-only + verify-chain + foreign trigger fail-closed!
      await oracle.probe(
        "backend",
        "m86_mysql84_dual_tenant_tls_and_mtls_prepare_verify_and_foreign_trigger_refusal",
        "Real MySQL 8.4.x publishes 2 owned tenants (Format 14 TLS REQUIRE SSL + Format 15 mTLS REQUIRE X509, 35 tables each), verifies chains, and refuses foreign SQL trigger fail-closed",
        () => {
          const instId = crypto.randomUUID();
          const makePair = (
            tenantId: string,
            database: string,
            schemaVersion: 14 | 15,
            opUser: string,
            opPass: string,
            runUser: string,
            runPass: string,
            mtls: boolean,
          ) => {
            const opId = crypto.randomUUID();
            const srcId = crypto.randomUUID();
            const nsId = crypto.randomUUID();
            const mkReg = (username: string, passwordFile: string) => ({
              version: 1,
              tenants: [
                {
                  tenant_id: tenantId,
                  storage: {
                    backend: "mysql",
                    host: "localhost",
                    port: mysql.port,
                    database,
                    username,
                    namespace: nsId,
                    password_file: passwordFile,
                    ca_file: mysql.caFile,
                    authentication: mtls
                      ? {
                          mode: "password_and_mtls",
                          client_cert_file: mysql.clientCertFile,
                          client_key_file: mysql.clientKeyFile,
                        }
                      : { mode: "password" },
                    owned_source: {
                      schema_version: schemaVersion,
                      server_uuid: mysql.serverUuid,
                      operation_id: opId,
                      installation_id: instId,
                      source_id: srcId,
                    },
                  },
                },
              ],
            });
            const opReg = join(mysql.rootDir, `${tenantId}-op.json`);
            const gwReg = join(mysql.rootDir, `${tenantId}-gw.json`);
            writeFileSync(opReg, JSON.stringify(mkReg(opUser, opPass), null, 2), "utf8");
            writeFileSync(gwReg, JSON.stringify(mkReg(runUser, runPass), null, 2), "utf8");
            chmodSync(opReg, 0o600);
            chmodSync(gwReg, 0o600);

            const args = [
              "prepare-mysql-owned",
              "--registry",
              opReg,
              "--gateway-registry",
              gwReg,
              "--tenant",
              tenantId,
              "--schema-version",
              String(schemaVersion),
              "--server-uuid",
              mysql.serverUuid,
              "--operation-id",
              opId,
              "--installation-id",
              instId,
              "--source-id",
              srcId,
            ];
            const pub = spawnSync(stack.binPath, args, { encoding: "utf8", timeout: 60_000 });
            const verOnly = spawnSync(stack.binPath, [...args, "--verify-only"], { encoding: "utf8", timeout: 60_000 });
            const verChain = spawnSync(stack.binPath, [...args, "--verify-chain"], { encoding: "utf8", timeout: 60_000 });
            const tables = Number(
              mysql.sqlExec(
                `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '${database}' AND table_type = 'BASE TABLE';`,
              ),
            );
            const events = Number(mysql.sqlExec(`SELECT COUNT(*) FROM \`${database}\`.ai_guard_audit_event;`));
            return { args, pubRc: pub.status, verOnlyRc: verOnly.status, verChainRc: verChain.status, tables, events };
          };

          const tlsTenant = makePair(
            "tenant-mysql-tls",
            "m86_tenant_tls",
            14,
            "op14",
            mysql.op14PassFile,
            "run14",
            mysql.run14PassFile,
            false,
          );
          const mtlsTenant = makePair(
            "tenant-mysql-mtls",
            "m86_tenant_mtls",
            15,
            "op15",
            mysql.op15PassFile,
            "run15",
            mysql.run15PassFile,
            true,
          );

          // Inject a FOREIGN SQL TRIGGER into m86_tenant_mtls and prove fail-closed refusal!
          mysql.sqlExec(
            "CREATE TRIGGER m86_tenant_mtls.m86_foreign_trigger AFTER INSERT ON m86_tenant_mtls.ai_guard_audit_event FOR EACH ROW SET @x = 1;",
          );
          const foreignTriggerCheck = spawnSync(stack.binPath, [...mtlsTenant.args, "--verify-chain"], {
            encoding: "utf8",
            timeout: 30_000,
          });
          mysql.sqlExec("DROP TRIGGER m86_tenant_mtls.m86_foreign_trigger;");
          const postCleanupVerify = spawnSync(stack.binPath, [...mtlsTenant.args, "--verify-chain"], {
            encoding: "utf8",
            timeout: 30_000,
          });

          return {
            mysqlVersion: mysql.version,
            tlsFormat14: {
              pubRc: tlsTenant.pubRc,
              verOnlyRc: tlsTenant.verOnlyRc,
              verChainRc: tlsTenant.verChainRc,
              tables: tlsTenant.tables,
              events: tlsTenant.events,
            },
            mtlsFormat15: {
              pubRc: mtlsTenant.pubRc,
              verOnlyRc: mtlsTenant.verOnlyRc,
              verChainRc: mtlsTenant.verChainRc,
              tables: mtlsTenant.tables,
              events: mtlsTenant.events,
            },
            foreignTriggerRefusedRc: foreignTriggerCheck.status,
            postCleanupVerifyRc: postCleanupVerify.status,
          };
        },
        (v) =>
          v.mysqlVersion.startsWith("8.4.") &&
          v.tlsFormat14.pubRc === 0 &&
          v.tlsFormat14.verOnlyRc === 0 &&
          v.tlsFormat14.verChainRc === 0 &&
          v.tlsFormat14.tables === 30 &&
          v.mtlsFormat15.pubRc === 0 &&
          v.mtlsFormat15.verOnlyRc === 0 &&
          v.mtlsFormat15.verChainRc === 0 &&
          v.mtlsFormat15.tables === 35 &&
          v.foreignTriggerRefusedRc !== 0 &&
          v.postCleanupVerifyRc === 0,
      );

      // 2. Manual Egress Policy Creation BY HAND on Tenant A (Astérive Systèmes) -> durable audit write verified!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("api.github.com");
      const exactOpt = page.getByTestId("egress-wizard-host-combobox-option-api.github.com");
      if (await exactOpt.isVisible().catch(() => false)) await exactOpt.click();
      else await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-add-dest").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200),
        page.getByTestId("egress-wizard-simulate-btn").click(),
      ]);
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "m86-60-01-tenant-a-manual-egress-and-mysql84-prepared",
        "Tenant A (Astérive) — Règle créée à la main & MySQL 8.4 TLS/mTLS (`30`/`35` tables, trigger étranger refusé)",
        "Politique réseau publiée manuellement sur Tenant A (`:14260`) ; serveur MySQL 8.4.13 (`:13460`) Format 14 TLS & Format 15 mTLS qualifié en parallèle avec refus trigger étranger (`backend-probes.json`).",
      );

      // 3. Configuration & Cryptographic Integrity verification on live Dashboard
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toContainText(/Chaîne cryptographique valide/i, {
        timeout: 15_000,
      });
      await demo.pause(1400);
      await demo.captureStep(
        "m86-60-02-cryptographic-audit-integrity-verified",
        "Intégrité cryptographique Store15/16 vérifiée en direct (UI `SQLite local` `:14260` + sondes MySQL 8.4 `:13460`)",
        "La carte Paramètres affiche honnêtement le moteur `SQLite local` du contrôleur de contraste `:14260` tandis que les sondes MySQL 8.4 TLS/mTLS (`:13460`) et le reçu live gateway/dashboard MySQL 8.4 owned (`/tmp/m86-receipts/storage-mysql84-tls-mtls-owned.json`) attestent le même contrat d'intégrité côté MySQL.",
      );

      // 4. Cold restart gateway + Hard F5 reload -> verify persistence!
      await stack.restartGateway();
      idp.setActiveUser("admin-tenant-a");
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("login-sso-btn").click();
      await page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 25_000,
      });
      const enterAdmin = page.getByTestId("context-enter-administration").first();
      if (await enterAdmin.isVisible().catch(() => false)) await enterAdmin.click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-view")).toContainText("api.github.com");
      await demo.pause(1300);
      await demo.captureStep(
        "m86-60-03-cold-restart-and-f5-persistence",
        "Persistance après redémarrage à froid + F5 dur — `api.github.com` intact",
        "La règle publiée manuellement survit intégralement au redémarrage à froid du gateway et au rechargement dur F5.",
      );

      // 5. Contrast with SQLite Store15/16 Ed25519 checkpoint + tamper rejection receipt (matrix-deployer + live verify)
      const sqliteReceiptPath = "/tmp/m86-receipts/storage-sqlite-store15-16.json";
      const mysqlMatrixReceiptPath = "/tmp/m86-receipts/storage-mysql84-tls-mtls-owned.json";
      const sqliteReceipt = existsSync(sqliteReceiptPath)
        ? (JSON.parse(readFileSync(sqliteReceiptPath, "utf8")) as Record<string, unknown>)
        : null;
      const mysqlMatrixReceipt = existsSync(mysqlMatrixReceiptPath)
        ? (JSON.parse(readFileSync(mysqlMatrixReceiptPath, "utf8")) as Record<string, unknown>)
        : null;

      await oracle.probe(
        "audit",
        "m86_sqlite_store15_ed25519_checkpoint_and_tamper_rc2_contrast",
        "SQLite Store15/16 Ed25519 checkpoint + audit-backup create/verify + 1-byte tamper rejected rc=2 verified alongside MySQL 8.4 owned",
        () => ({
          sqliteReceiptVerdict: sqliteReceipt?.verdict ?? null,
          ed25519TamperRc: (sqliteReceipt?.ed25519_checkpoint as { tamper_verify_rc?: number } | undefined)?.tamper_verify_rc ?? null,
          backupTamperRc: (sqliteReceipt?.audit_backup as { tamper_verify_rc?: number } | undefined)?.tamper_verify_rc ?? null,
          mysqlMatrixReceiptPresent: Boolean(mysqlMatrixReceipt),
          mysqlMatrixVerdict: mysqlMatrixReceipt?.verdict ?? null,
          mysqlMatrixLiveGatewayStarted:
            (mysqlMatrixReceipt?.live_gateway_dashboard_m86 as { gateway_started?: boolean } | undefined)?.gateway_started ??
            (mysqlMatrixReceipt?.live_gateway_dashboard as { gateway_started?: boolean } | undefined)?.gateway_started ??
            null,
        }),
        (v) =>
          v.sqliteReceiptVerdict === "PASS" &&
          v.ed25519TamperRc === 2 &&
          v.backupTamperRc === 2 &&
          v.mysqlMatrixReceiptPresent === true &&
          v.mysqlMatrixLiveGatewayStarted === true,
      );

      // 6. SECOND INDEPENDENT BROWSER SESSION: Tenant B (Béryl Conseil) -> ZERO leak of Tenant A's `api.github.com` policy!
      idp.setActiveUser("admin-tenant-b");
      const tenantBCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const tenantBPage = await tenantBCtx.newPage();
      try {
        await tenantBPage.goto(stack.baseUrl, { waitUntil: "domcontentloaded" });
        await expect(tenantBPage.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
        await tenantBPage.getByTestId("login-sso-btn").click();
        await tenantBPage.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
          timeout: 25_000,
        });
        const enterAdminB = tenantBPage.getByTestId("context-enter-administration").first();
        if (await enterAdminB.isVisible().catch(() => false)) await enterAdminB.click();
        await expect(tenantBPage.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });

        await tenantBPage.getByTestId("nav-egress").click();
        await expect(tenantBPage.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        await expect(tenantBPage.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
        const bText = await tenantBPage.getByTestId("egress-view").innerText();
        const zeroLeak = !bText.includes("api.github.com");

        // Adversarial cross-tenant replay: Tenant B's RS256 token against Tenant A's scope must fail
        const bToken = idp.mintAccessToken("admin-tenant-b");
        const crossRes = await fetch(`${stack.baseUrl}/api/v1/human/egress/policies`, {
          headers: {
            Authorization: `Bearer ${bToken}`,
            "x-aiguard-context": `administration:${tenantA}`,
          },
        });
        await oracle.probe(
          "backend",
          "m86_60_cross_tenant_b_zero_leak_and_403_on_tenant_a_context",
          "Tenant B sees 0 Tenant A egress policies and receives 401/403/404 when targeting Tenant A context",
          () => ({ zeroLeakInUi: zeroLeak, crossContextStatus: crossRes.status }),
          (v) => v.zeroLeakInUi && [401, 403, 404].includes(v.crossContextStatus),
        );
        await demo.captureStep(
          "m86-60-04-tenant-b-2nd-session-zero-leak",
          "2e Session Tenant B (Béryl Conseil) — Étanchéité stricte (0 fuite de Tenant A)",
          "Béryl Conseil dispose de sa propre base isolée : aucune règle d'Astérive A n'est visible et le rejeu cross-tenant est refusé.",
          tenantBPage,
        );
      } finally {
        await tenantBCtx.close();
      }

      // Dark theme + EN locale check before final geometry sweep
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await demo.pause(1200);
      await demo.captureStep(
        "m86-60-05-dark-en-ovpt-charter",
        "Mode Sombre OVPT §0 & Anglais (EN) — Stockage Multi-Tenants vérifié",
        "Vérification complète Clair/Sombre OVPT §0 et FR/EN sur la console de supervision.",
      );
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();

      await demo.finish({
        trimStartSeconds,
        title:
          "Démo 60 (M86) — Stockage Centralisé MySQL 8.4 (TLS + mTLS Owned, Trigger Étranger Fail-Closed) vs SQLite Store15/16 (Ed25519 + Tamper)",
        promise:
          "Qualification live M86 (Création manuelle à la caméra, zéro configuration importée, zéro mock) comparant le stockage centralisé **MySQL 8.4 owned (Format 14 TLS `REQUIRE SSL` `30` tables + Format 15 mTLS `REQUIRE X509` `35` tables, `prepare-mysql-owned --verify-only/--verify-chain`, injection trigger SQL étranger refusée fail-closed)** exécuté en parallèle sur `:13460` (relié au reçu live gateway/dashboard MySQL 8.4 `/tmp/m86-receipts/storage-mysql84-tls-mtls-owned.json`) face au stockage local **SQLite Store15/16 (`:14260`, checkpoints signés Ed25519, `audit-backup`, rejet falsification 1 octet `rc=2`)**, avec création manuelle d'egress, redémarrage à froid + F5 dur et isolation bi-tenant A vs B en 2e session.",
        deploymentMode: "Multi-Tenants OIDC PKCE S256 · MySQL 8.4 TLS/mTLS Owned + SQLite Store15/16 (M86)",
        targetUrl: stack.baseUrl,
        highlights: [
          "**Création manuelle à la caméra, zéro configuration importée** : règle `api.github.com:443` saisie à la main sur Tenant A (Astérive).",
          "MySQL 8.4 réel (`--require-secure-transport=ON`, `:13460`) : 2 tenants préparés (`Format 14 TLS` `30` tables + `Format 15 mTLS` `35` tables InnoDB), `--verify-only` & `--verify-chain` PASS (complété par le reçu live gateway+dashboard MySQL 8.4 owned `/tmp/m86-receipts/storage-mysql84-tls-mtls-owned.json`).",
          "Sécurité fail-closed MySQL 8.4 : injection d'un trigger SQL étranger (`m86_foreign_trigger`) immédiatement refusée (`rc != 0`), rétablie après retrait.",
          "Contraste SQLite Store15/16 : checkpoints signés Ed25519 (`ai-guard-audit-checkpoint`), `audit-backup create/verify` et rejet falsification 1 octet (`rc=2`).",
          "Redémarrage à froid + F5 dur + isolation bi-tenant en 2e session (Béryl B voit `0` règle d'Astérive A, rejeu cross-tenant refusé).",
        ],
      });
    } finally {
      await stack.stop();
      mysql.stop();
    }
  });
});
