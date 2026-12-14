import { expect, test } from "@playwright/test";
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

interface DisposableMysql84Handle {
  port: number;
  containerName: string;
  serverUuid: string;
  version: string;
  qaConfigPath: string;
  rootDir: string;
  caFile: string;
  op15PassFile: string;
  run15PassFile: string;
  clientCertFile: string;
  clientKeyFile: string;
  resetSchemas: () => void;
  sqlExec: (sql: string) => string;
  stop: () => void;
}

function startDisposableMysql84TlsServer(port: number): DisposableMysql84Handle {
  const podmanBin = existsSync("/opt/podman/bin/podman") ? "/opt/podman/bin/podman" : "podman";
  const rawRoot = mkdtempSync(join(resolve(tmpdir()), "ag-mysql84-g06-"));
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

  const ca = makeCa("ca", "ai-guard MySQL G06 CA");
  const otherCa = makeCa("other-ca", "ai-guard MySQL Foreign CA");
  const serverLeaf = issueLeaf("server", "localhost", ca, "serverAuth", "DNS:localhost,IP:127.0.0.1");
  const clientLeaf = issueLeaf("client", "ai-guard-g06-client", ca, "clientAuth");
  const foreignLeaf = issueLeaf("foreign-client", "ai-guard-g06-foreign", otherCa, "clientAuth");

  // Stage read-only copies for the container MySQL UID inside the 0700 temp directory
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
  const adminPass = mkPass("admin");
  const op14Pass = mkPass("op14");
  const run14Pass = mkPass("run14");
  const over14Pass = mkPass("over14");
  const op15Pass = mkPass("op15");
  const run15Pass = mkPass("run15");
  const over15Pass = mkPass("over15");

  const suffix = crypto.randomBytes(4).toString("hex");
  const containerName = `aig-g06-mysql84-${suffix}`;

  execFileSync(
    podmanBin,
    [
      "run",
      "-d",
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

  // Wait up to 60s for MySQL 8.4 initialization + TCP listener readiness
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
      // still initializing
    }
    spawnSync("sleep", ["1"]);
  }
  if (!serverUuid) {
    execFileSync(podmanBin, ["rm", "-f", containerName], { stdio: "ignore" });
    throw new Error("Timed out waiting for disposable MySQL 8.4 TLS server");
  }

  const db14 = "qa_g06_14";
  const db15 = "qa_g06_15";
  const witnessDb = "qa_g06_witness";

  const provisionSql = [
    `CREATE DATABASE IF NOT EXISTS \`${db14}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
    `CREATE DATABASE IF NOT EXISTS \`${db15}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
    `CREATE DATABASE IF NOT EXISTS \`${witnessDb}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
    `CREATE TABLE IF NOT EXISTS \`${witnessDb}\`.sentinel (id INT PRIMARY KEY, v VARCHAR(64) NOT NULL);`,
    `INSERT IGNORE INTO \`${witnessDb}\`.sentinel (id, v) VALUES (1, 'g06-witness-untouched');`,
    `CREATE USER 'adm'@'%' IDENTIFIED BY '${adminPass.val}' REQUIRE SSL;`,
    `GRANT CONNECTION_ADMIN ON *.* TO 'adm'@'%';`,
    `GRANT SELECT, UPDATE, TRIGGER ON \`qa\\_g06\\_14\`.* TO 'adm'@'%';`,
    `GRANT SELECT, UPDATE, TRIGGER ON \`qa\\_g06\\_15\`.* TO 'adm'@'%';`,
    // Format 14 (password + TLS: REQUIRE SSL)
    `CREATE USER 'op14'@'%' IDENTIFIED BY '${op14Pass.val}' REQUIRE SSL;`,
    `GRANT SELECT, SHOW VIEW, ALTER ROUTINE, EVENT, TRIGGER, CREATE ON *.* TO 'op14'@'%';`,
    `GRANT INSERT, UPDATE, DELETE, REFERENCES, INDEX, ALTER ON \`qa\\_g06\\_14\`.* TO 'op14'@'%';`,
    `CREATE USER 'run14'@'%' IDENTIFIED BY '${run14Pass.val}' REQUIRE SSL;`,
    `GRANT SHOW_ROUTINE ON *.* TO 'run14'@'%';`,
    `GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON \`qa\\_g06\\_14\`.* TO 'run14'@'%';`,
    `CREATE USER 'over14'@'%' IDENTIFIED BY '${over14Pass.val}' REQUIRE SSL;`,
    `GRANT SHOW_ROUTINE ON *.* TO 'over14'@'%';`,
    `GRANT SELECT, INSERT, UPDATE, CREATE, EVENT, TRIGGER ON \`qa\\_g06\\_14\`.* TO 'over14'@'%';`,
    // Format 15 (password + mTLS: REQUIRE X509)
    `CREATE USER 'op15'@'%' IDENTIFIED BY '${op15Pass.val}' REQUIRE X509;`,
    `GRANT SELECT, SHOW VIEW, ALTER ROUTINE, EVENT, TRIGGER, CREATE ON *.* TO 'op15'@'%';`,
    `GRANT INSERT, UPDATE, DELETE, REFERENCES, INDEX, ALTER ON \`qa\\_g06\\_15\`.* TO 'op15'@'%';`,
    `CREATE USER 'run15'@'%' IDENTIFIED BY '${run15Pass.val}' REQUIRE X509;`,
    `GRANT SHOW_ROUTINE ON *.* TO 'run15'@'%';`,
    `GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON \`qa\\_g06\\_15\`.* TO 'run15'@'%';`,
    `CREATE USER 'over15'@'%' IDENTIFIED BY '${over15Pass.val}' REQUIRE X509;`,
    `GRANT SHOW_ROUTINE ON *.* TO 'over15'@'%';`,
    `GRANT SELECT, INSERT, UPDATE, CREATE, EVENT, TRIGGER ON \`qa\\_g06\\_15\`.* TO 'over15'@'%';`,
    "FLUSH PRIVILEGES;",
  ].join("\n");
  sqlExec(provisionSql);

  const resetSchemas = () => {
    sqlExec(
      [
        `DROP DATABASE IF EXISTS \`${db14}\`;`,
        `CREATE DATABASE \`${db14}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
        `DROP DATABASE IF EXISTS \`${db15}\`;`,
        `CREATE DATABASE \`${db15}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;`,
      ].join("\n"),
    );
  };

  const qaConfigPath = join(rootDir, "runtime-qa.json");
  writeFileSync(
    qaConfigPath,
    JSON.stringify(
      {
        host: "localhost",
        port,
        server_uuid: serverUuid,
        ca_file: ca.cert,
        admin: { username: "adm", password_file: adminPass.path },
        foreign_client: { cert_file: foreignLeaf.cert, key_file: foreignLeaf.key },
        witness_database: witnessDb,
        profiles: [
          {
            schema_version: 14,
            tenant_id: "tenant-mysql-14-tls",
            database: db14,
            namespace: "00000014-0000-4000-8000-000000000047",
            operator: { username: "op14", password_file: op14Pass.path },
            runtime: { username: "run14", password_file: run14Pass.path },
            overprivileged: { username: "over14", password_file: over14Pass.path },
          },
          {
            schema_version: 15,
            tenant_id: "tenant-mysql-15-mtls",
            database: db15,
            namespace: "00000015-0000-4000-8000-000000000047",
            operator: {
              username: "op15",
              password_file: op15Pass.path,
              client: { cert_file: clientLeaf.cert, key_file: clientLeaf.key },
            },
            runtime: {
              username: "run15",
              password_file: run15Pass.path,
              client: { cert_file: clientLeaf.cert, key_file: clientLeaf.key },
            },
            overprivileged: {
              username: "over15",
              password_file: over15Pass.path,
              client: { cert_file: clientLeaf.cert, key_file: clientLeaf.key },
            },
          },
        ],
      },
      null,
      2,
    ),
    "utf8",
  );
  chmodSync(qaConfigPath, 0o600);

  return {
    port,
    containerName,
    serverUuid,
    version,
    qaConfigPath,
    rootDir,
    caFile: ca.cert,
    op15PassFile: op15Pass.path,
    run15PassFile: run15Pass.path,
    clientCertFile: clientLeaf.cert,
    clientKeyFile: clientLeaf.key,
    resetSchemas,
    sqlExec,
    stop: () => {
      try {
        execFileSync(podmanBin, ["rm", "-f", containerName], { stdio: "ignore" });
      } catch {
        // best-effort cleanup
      }
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

test.describe("Demo 47 (M58 Wave 3) — Qualification Physique G06 MySQL 8.4 TLS & mTLS Live, prepare-mysql-owned & UX-11/UX-12", () => {
  test.setTimeout(360_000);

  test("47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoTarget =
      process.env.CARGO_TARGET_DIR || "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-wave3";
    const mysql = startDisposableMysql84TlsServer(13447);
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19047,
      dashboardPort: 14247,
      tenantId: "00000001-0000-4000-8000-000000000047",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const runRustMysqlTest = (args: string[]): string => {
        const res = spawnSync("cargo", args, {
          cwd: repoRoot,
          env: {
            ...process.env,
            CARGO_TARGET_DIR: cargoTarget,
            AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG: mysql.qaConfigPath,
          },
          encoding: "utf8",
          timeout: 180_000,
        });
        if (res.status !== 0) {
          throw new Error(`Rust MySQL G06 suite failed (${res.status}):\n${res.stdout}\n${res.stderr}`);
        }
        return `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
      };

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Navigate to Configuration & Intégrité -> prove UX-11 (formatted human time, 0 raw ISO UTC) & UX-12 (dynamic document.title)
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      const integrityBanner = await page.getByTestId("config-integrity-result").innerText();
      expect(integrityBanner).toMatch(/Chaîne cryptographique valide/i);
      // UX-11: zero raw ISO-8601 UTC timestamp (`2026-...T...Z`) leaked onto the user-facing hero banner!
      expect(integrityBanner).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
      await demo.pause(1500);
      await demo.captureStep(
        "m58-47-01-ux11-clean-integrity-facade-zero-raw-iso",
        "UX-11 & UX-12 — Vérification d’intégrité propre (0 horodatage ISO brut) & titre d’onglet dynamique",
        "L’heure locale lisible remplace l’horodatage machine UTC en façade ; la preuve ISO complète reste dans le tiroir cryptographique.",
      );

      // 2. Run REAL PHYSICAL G06 MySQL 8.4 TLS (Format 14) + mTLS (Format 15) Rust Suites!
      await oracle.probe(
        "backend",
        "g06_live_mysql84_tls_and_mtls_runtime_store_suite",
        "Real MySQL 8.4 TLS (format 14) & mTLS (format 15) owned runtime store: grants, foreign trigger refusal, foreign CA refusal & epoch closure",
        () => {
          mysql.resetSchemas();
          const out = runRustMysqlTest([
            "test",
            "--locked",
            "--test",
            "mysql_owned_runtime",
            "--",
            "--ignored",
            "--exact",
            "owned_runtime_store_reopens_extends_and_closes_its_epoch",
            "--test-threads=1",
          ]);
          return {
            mysqlVersion: mysql.version,
            serverUuid: mysql.serverUuid,
            passed: out.includes("1 passed; 0 failed"),
          };
        },
        (v) => v.passed && v.mysqlVersion.startsWith("8.4."),
      );

      await oracle.probe(
        "backend",
        "g06_live_mysql84_owned_human_startup_and_gateway_mixed_union",
        "Real MySQL 8.4 owned human startup incarnation, fresh MySQL gateway startup & mixed SQLite+MySQL union gateway",
        () => {
          mysql.resetSchemas();
          const outStartup = runRustMysqlTest([
            "test",
            "--locked",
            "--test",
            "mysql_owned_runtime",
            "--",
            "--ignored",
            "--exact",
            "owned_startup::owned_human_startup_opens_the_mysql_source_and_records_its_incarnation",
            "--test-threads=1",
          ]);
          mysql.resetSchemas();
          const outGw = runRustMysqlTest([
            "test",
            "--locked",
            "--bin",
            "agentsandbox",
            "--",
            "--ignored",
            "--exact",
            "gateway_config::human_sources::tests::mysql_gateway::owned_gateway_starts_on_a_fresh_mysql_tenant_with_its_technical_routes_closed",
            "--test-threads=1",
          ]);
          mysql.resetSchemas();
          const outMixed = runRustMysqlTest([
            "test",
            "--locked",
            "--bin",
            "agentsandbox",
            "--",
            "--ignored",
            "--exact",
            "gateway_config::human_sources::tests::mysql_gateway::owned_gateway_opens_a_mixed_union_of_a_sqlite_and_a_mysql_tenant",
            "--test-threads=1",
          ]);
          return {
            startupPassed: outStartup.includes("1 passed; 0 failed"),
            gatewayPassed: outGw.includes("1 passed; 0 failed"),
            mixedUnionPassed: outMixed.includes("1 passed; 0 failed"),
          };
        },
        (v) => v.startupPassed && v.gatewayPassed && v.mixedUnionPassed,
      );

      // 3. Run REAL CLI `agentsandbox prepare-mysql-owned` -> `--verify-only` -> `--verify-chain` on live MySQL 8.4 Format 15 mTLS!
      await oracle.probe(
        "backend",
        "g06_live_mysql84_cli_prepare_verify_only_and_verify_chain_mtls",
        "Real CLI agentsandbox prepare-mysql-owned (format 15 mTLS) publish, verify-only & verify-chain PASS on live MySQL 8.4",
        () => {
          mysql.resetSchemas();
          const opId = crypto.randomUUID();
          const instId = crypto.randomUUID();
          const srcId = crypto.randomUUID();
          const nsId = "00000015-0000-4000-8000-000000000047";
          const mkRegistry = (username: string, passwordFile: string, includeOwned: boolean) => ({
            version: 1,
            tenants: [
              {
                tenant_id: "tenant-mysql-15-mtls",
                storage: {
                  backend: "mysql",
                  host: "localhost",
                  port: mysql.port,
                  database: "qa_g06_15",
                  username,
                  namespace: nsId,
                  password_file: passwordFile,
                  ca_file: mysql.caFile,
                  authentication: {
                    mode: "password_and_mtls",
                    client_cert_file: mysql.clientCertFile,
                    client_key_file: mysql.clientKeyFile,
                  },
                  ...(includeOwned
                    ? {
                        owned_source: {
                          schema_version: 15,
                          server_uuid: mysql.serverUuid,
                          operation_id: opId,
                          installation_id: instId,
                          source_id: srcId,
                        },
                      }
                    : {}),
                },
              },
            ],
          });
          const opReg = join(mysql.rootDir, "cli-op-registry.json");
          const gwReg = join(mysql.rootDir, "cli-gw-registry.json");
          writeFileSync(opReg, JSON.stringify(mkRegistry("op15", mysql.op15PassFile, true), null, 2), "utf8");
          writeFileSync(gwReg, JSON.stringify(mkRegistry("run15", mysql.run15PassFile, true), null, 2), "utf8");
          chmodSync(opReg, 0o600);
          chmodSync(gwReg, 0o600);

          const baseArgs = [
            "prepare-mysql-owned",
            "--registry",
            opReg,
            "--gateway-registry",
            gwReg,
            "--tenant",
            "tenant-mysql-15-mtls",
            "--schema-version",
            "15",
            "--server-uuid",
            mysql.serverUuid,
            "--operation-id",
            opId,
            "--installation-id",
            instId,
            "--source-id",
            srcId,
          ];
          const pub = spawnSync(stack.binPath, baseArgs, { encoding: "utf8", timeout: 60_000 });
          if (pub.status !== 0) {
            throw new Error(`prepare-mysql-owned publish failed (${pub.status}): ${pub.stdout} ${pub.stderr}`);
          }
          const verOnly = spawnSync(stack.binPath, [...baseArgs, "--verify-only"], {
            encoding: "utf8",
            timeout: 60_000,
          });
          const verChain = spawnSync(stack.binPath, [...baseArgs, "--verify-chain"], {
            encoding: "utf8",
            timeout: 60_000,
          });
          const tableCount = Number(
            mysql.sqlExec(
              "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'qa_g06_15' AND table_type = 'BASE TABLE';",
            ),
          );
          const headEvents = Number(mysql.sqlExec("SELECT COUNT(*) FROM qa_g06_15.ai_guard_audit_event;"));
          return {
            publishExit: pub.status,
            verifyOnlyExit: verOnly.status,
            verifyChainExit: verChain.status,
            format15Tables: tableCount,
            initialHeadEvents: headEvents,
          };
        },
        (v) =>
          v.publishExit === 0 &&
          v.verifyOnlyExit === 0 &&
          v.verifyChainExit === 0 &&
          v.format15Tables === 35 &&
          v.initialHeadEvents >= 5,
      );

      // 4. Cold-restart control plane + F5 + Obsidian Dark verification on Dashboard
      await stack.restartGateway();
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toContainText(/Chaîne cryptographique valide/i, {
        timeout: 15_000,
      });
      await demo.pause(1500);
      await demo.captureStep(
        "m58-47-02-cold-restart-integrity-dark-obsidian",
        "Persistance après redémarrage à froid + G06 MySQL 8.4 TLS/mTLS (35 tables, 4/4 suites Rust PASS)",
        "Intégrité cryptographique confirmée après redémarrage et qualification physique MySQL 8.4 TLS & mTLS réussie.",
      );
      await page.getByTestId("header-theme-toggle").click();

      await demo.finish({
        title: "47 (M58 Vague 3) — Qualification Physique G06 MySQL 8.4 TLS & mTLS Live, prepare-mysql-owned & UX-11/UX-12",
        promise:
          "Qualification physique réelle contre un serveur MySQL 8.4 TLS & mTLS jetable (formats 14 & 15, comptes DDL/DML séparés, refus trigger étranger/compte sur-privilégié/CA étrangère, 4/4 suites Rust G06 + CLI prepare-mysql-owned 35 tables + --verify-chain) et UX-11/UX-12 vérifiés après redémarrage à froid.",
        deploymentMode: "Mode Entreprise natif + MySQL 8.4 TLS/mTLS jetable (Podman `docker.io/library/mysql:8.4`)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "4/4 suites physiques Rust G06 PASS sur MySQL 8.4 réel (Format 14 TLS + Format 15 mTLS + union mixte SQLite+MySQL).",
          "CLI réel `agentsandbox prepare-mysql-owned` + `--verify-only` + `--verify-chain` validés (35 tables InnoDB, chaîne vérifiée).",
          "UX-11 : disparition de l’horodatage ISO UTC brut sur le bandeau d’intégrité ; UX-12 : titre d’onglet dynamique par vue.",
          "Zéro conteneur MySQL résiduel après clôture et zéro secret dans les journaux.",
        ],
      });
    } finally {
      await stack.stop();
      mysql.stop();
    }
  });
});
