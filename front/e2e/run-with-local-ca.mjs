#!/usr/bin/env node
/**
 * Runs a Playwright / Node E2E command with NODE_EXTRA_CA_CERTS populated from
 * the local private PKI public certificates (ovtp-ops public CA + local loopback
 * TLS proxy cert) so both Node (`route.fetch`) and Chromium enforce strict TLS
 * verification without ever disabling certificate checks.
 */
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const DEFAULT_OVTP_CA = "/Volumes/personal_folder/ovtp-ops/.state/public/ca.crt";

function collectPublicCerts() {
  const certs = [];
  if (process.env.NODE_EXTRA_CA_CERTS && existsSync(process.env.NODE_EXTRA_CA_CERTS)) {
    certs.push(readFileSync(process.env.NODE_EXTRA_CA_CERTS, "utf8").trim());
  }
  if (existsSync(DEFAULT_OVTP_CA)) {
    certs.push(readFileSync(DEFAULT_OVTP_CA, "utf8").trim());
  }
  for (const container of ["ai-guard-live-tls-proxy-1", "ai-guard-oss-tls-proxy-1"]) {
    try {
      const pem = execFileSync("docker", ["exec", container, "cat", "/etc/nginx/tls-certs/server.crt"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 4_000,
      }).trim();
      if (pem.includes("BEGIN CERTIFICATE") && !certs.includes(pem)) {
        certs.push(pem);
      }
    } catch {
      // ignore if container is not running
    }
  }
  return certs.filter(Boolean);
}

const [, , cmd, ...args] = process.argv;
if (!cmd) {
  console.error("Usage: node e2e/run-with-local-ca.mjs <command> [args...]");
  process.exit(2);
}

const certs = collectPublicCerts();
let tempDir = null;
const env = { ...process.env };
if (certs.length > 0) {
  tempDir = mkdtempSync(join(tmpdir(), "aig-e2e-ca-"));
  const bundlePath = join(tempDir, "local-ca-bundle.pem");
  writeFileSync(bundlePath, `${certs.join("\n")}\n`, "utf8");
  chmodSync(bundlePath, 0o600);
  env.NODE_EXTRA_CA_CERTS = bundlePath;
}

const child = spawn(cmd, args, { stdio: "inherit", env });
child.on("exit", (code, signal) => {
  if (tempDir) rmSync(tempDir, { recursive: true, force: true });
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});
