import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

const DEFAULT_OVTP_CA_PATH = "/Volumes/personal_folder/ovtp-ops/.state/public/ca.crt";

function spkiSha256FromPem(pem: string): string | null {
  try {
    const cert = new crypto.X509Certificate(pem);
    const der = cert.publicKey.export({ type: "spki", format: "der" });
    return crypto.createHash("sha256").update(der).digest("base64");
  } catch {
    return null;
  }
}

function readDockerLocalTlsCertPems(targetUrl: string): string[] {
  const containers = targetUrl.includes(":18446")
    ? ["ai-guard-oss-tls-proxy-1", "ai-guard-live-tls-proxy-1"]
    : ["ai-guard-live-tls-proxy-1", "ai-guard-oss-tls-proxy-1"];
  const pems: string[] = [];
  for (const container of containers) {
    try {
      const pem = execFileSync("docker", ["exec", container, "cat", "/etc/nginx/tls-certs/server.crt"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 4_000,
      });
      if (pem.includes("BEGIN CERTIFICATE") && !pems.includes(pem)) {
        pems.push(pem);
      }
    } catch {
      // try next container
    }
  }
  return pems;
}

function readVerifiedHostLeafPem(host: string, port: number, caPath: string): string | null {
  try {
    const out = execFileSync(
      "openssl",
      [
        "s_client",
        "-connect",
        `${host}:${port}`,
        "-servername",
        host,
        "-CAfile",
        caPath,
        "-verify_return_error",
      ],
      {
        input: "",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "ignore"],
        timeout: 4_000,
      },
    );
    const match = out.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/);
    return match ? match[0] : null;
  } catch {
    return null;
  }
}

/**
 * Returns Chromium `--ignore-certificate-errors-spki-list=<pins>` strictly pinned
 * to the exact cryptographic SHA-256 SPKI hashes of local or homelab private PKI
 * certificates verified via `-CAfile <ca> -verify_return_error` (never global
 * `ignoreHTTPSErrors: true`). Any unpinned / MITM certificate is rejected fail-closed.
 */
export function resolvePinnedLocalSpkiArgs(
  targetUrl: string,
  extraHosts: readonly string[] = [],
  caFileOverride?: string,
): string[] {
  const pins = new Set<string>();

  // 1. Explicit SPKI pins from env (comma-separated base64 SHA-256 SPKIs)
  for (const raw of (process.env.AI_GUARD_E2E_TRUSTED_SPKI_PINS || "").split(",")) {
    const trimmed = raw.trim();
    if (trimmed) pins.add(trimmed);
  }

  // 2. Explicit PEM certificate files from env or Homelab CA override
  const certFiles = (process.env.AI_GUARD_E2E_TRUSTED_CERT_FILES || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const explicitCa = caFileOverride || process.env.OVPT_TLS_CA_FILE || "";
  if (explicitCa && existsSync(explicitCa)) {
    certFiles.push(explicitCa);
  }
  if (existsSync(DEFAULT_OVTP_CA_PATH)) {
    certFiles.push(DEFAULT_OVTP_CA_PATH);
  }
  for (const file of certFiles) {
    if (!existsSync(file)) continue;
    const pem = readFileSync(file, "utf8");
    const pin = spkiSha256FromPem(pem);
    if (pin) pins.add(pin);
  }

  // 3. Verify live Homelab / target HTTPS leaf certs against the explicit CA before pinning SPKI.
  if (explicitCa && existsSync(explicitCa)) {
    const hostPorts = new Map<string, number>();
    try {
      const parsed = new URL(targetUrl);
      if (parsed.protocol === "https:") {
        hostPorts.set(parsed.hostname, Number(parsed.port || 443));
      }
    } catch {
      // ignore invalid URL
    }
    for (const h of extraHosts) {
      if (!h) continue;
      if (h.includes("://")) {
        try {
          const parsed = new URL(h);
          if (parsed.protocol === "https:") hostPorts.set(parsed.hostname, Number(parsed.port || 443));
        } catch {
          // ignore
        }
      } else {
        hostPorts.set(h, 443);
      }
    }
    for (const [host, port] of hostPorts) {
      const leafPem = readVerifiedHostLeafPem(host, port, explicitCa);
      if (leafPem) {
        const pin = spkiSha256FromPem(leafPem);
        if (pin) pins.add(pin);
      }
    }
  }

  // 4. When running locally with the ovtp-ops public CA present, verify the live
  // sso.ovpt.test:18440 leaf cert against that exact CA before pinning its SPKI.
  if (existsSync(DEFAULT_OVTP_CA_PATH)) {
    const ssoLeafPem = readVerifiedHostLeafPem("sso.ovpt.test", 18440, DEFAULT_OVTP_CA_PATH);
    if (ssoLeafPem) {
      const pin = spkiSha256FromPem(ssoLeafPem);
      if (pin) pins.add(pin);
    }
  }

  // 5. When targeting the local loopback TLS proxy (127.0.0.1:18444 / 18446),
  // pin its exact certificate public key SPKI read directly from the proxy volume.
  if (/^https:\/\/127\.0\.0\.1:(18444|18446)\b/.test(targetUrl)) {
    for (const localPem of readDockerLocalTlsCertPems(targetUrl)) {
      const pin = spkiSha256FromPem(localPem);
      if (pin) pins.add(pin);
    }
  }

  if (pins.size === 0) return [];
  return [`--ignore-certificate-errors-spki-list=${Array.from(pins).join(",")}`];
}
