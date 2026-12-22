#!/usr/bin/env node
/**
 * Automated Clean -> Realistic Multi-Tenant Seed script for ai-guard demo campaigns.
 *
 * Safety invariants:
 * - NEVER touches `ovtp_ops_pg_data` or `/Volumes/personal_folder/ovtp-ops/.state/`.
 * - Cleans only disposable ai-guard temporary demo containers (`ag-ps-*`) and resets
 *   multi-tenant egress policies + realistic audited activity on `ai-guard-live` via
 *   the authenticated human API (zero raw DB tampering, preserves audit hash chains).
 * - Credentials stay strictly in RAM; zero passwords, tokens, or keys are ever printed.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { resolve } from "node:path";

const LIVE_URL = process.env.AI_GUARD_LIVE_URL || "https://127.0.0.1:18444";
const OSS_URL = process.env.AI_GUARD_OSS_URL || "https://127.0.0.1:18446";
const KC_DISCOVERY_URL =
  process.env.OVTP_OIDC_DISCOVERY_URL ||
  "https://sso.ovpt.test:18440/realms/ai-guard/.well-known/openid-configuration";

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function resolveLocalPassword(username) {
  const upper = username.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  const fromEnv = process.env[`AI_GUARD_DEMO_LOCAL_${upper}_PASS`];
  if (fromEnv) return fromEnv;

  let quickTestPath = resolve(process.cwd(), "..", "QUICK_TEST.local.md");
  if (!existsSync(quickTestPath)) {
    try {
      const commonDir = execFileSync("git", ["rev-parse", "--git-common-dir"], {
        cwd: resolve(process.cwd(), ".."),
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (commonDir) {
        quickTestPath = resolve(resolve(process.cwd(), ".."), commonDir, "..", "QUICK_TEST.local.md");
      }
    } catch {
      // ignore
    }
  }
  if (existsSync(quickTestPath)) {
    const raw = readFileSync(quickTestPath, "utf8");
    const header = "## 2. Comptes de test — Docker Compose Local";
    const startIdx = raw.indexOf(header);
    if (startIdx !== -1) {
      const nextIdx = raw.indexOf("\n## ", startIdx + header.length);
      const section = nextIdx === -1 ? raw.slice(startIdx) : raw.slice(startIdx, nextIdx);
      const m = section.match(new RegExp(`\\|\\s*\`${escapeRegExp(username)}\`\\s*\\|\\s*\`([^\`]+)\`\\s*\\|`));
      if (m && m[1]) return m[1];
    }
  }
  return username;
}

const DEFAULT_DEMO_CA_PATH = "/Volumes/personal_folder/ovtp-ops/.state/public/ca.crt";

function resolveExplicitDemoCa() {
  const certs = [];
  for (const candidate of [
    process.env.AI_GUARD_DEMO_CA_CERT,
    process.env.NODE_EXTRA_CA_CERTS,
    DEFAULT_DEMO_CA_PATH,
  ]) {
    if (candidate && existsSync(candidate)) {
      const pem = readFileSync(candidate, "utf8").trim();
      if (pem.includes("BEGIN CERTIFICATE") && !certs.includes(pem)) {
        certs.push(pem);
      }
    }
  }
  return certs.length > 0 ? certs.join("\n") : undefined;
}

function rawRequest(rawUrl, options = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const ca = isHttps ? resolveExplicitDemoCa() : undefined;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method || "GET",
        headers: options.headers || {},
        ...(isHttps ? { rejectUnauthorized: true, ...(ca ? { ca } : {}) } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", rejectPromise);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function mergeCookies(jar, setCookie) {
  if (!setCookie) return;
  const arr = Array.isArray(setCookie) ? setCookie : [setCookie];
  for (const raw of arr) {
    const first = raw.split(";")[0];
    if (!first) continue;
    const eq = first.indexOf("=");
    if (eq > 0) jar.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
  }
}

function cookieHeader(jar) {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

/** Performs real OIDC Authorization Code + PKCE S256 login strictly in memory. */
async function loginOidcSession(baseUrl, username, password) {
  const appJar = new Map();
  const idpJar = new Map();
  const origin = new URL(baseUrl).origin;

  const startBody = JSON.stringify({ version: 1 });
  const startRes = await rawRequest(`${baseUrl}/auth/oidc/start`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(startBody)),
      Origin: origin,
    },
    body: startBody,
  });
  if (startRes.status !== 200) {
    throw new Error(`OIDC start failed for ${username} (HTTP ${startRes.status})`);
  }
  mergeCookies(appJar, startRes.headers["set-cookie"]);
  const startDoc = JSON.parse(startRes.body);

  const authRes = await rawRequest(startDoc.authorization_url, { method: "GET" });
  if (authRes.status !== 200) {
    throw new Error(`IdP authorization page failed for ${username} (HTTP ${authRes.status})`);
  }
  mergeCookies(idpJar, authRes.headers["set-cookie"]);
  const actionMatch = authRes.body.match(/action="([^"]+)"/);
  if (!actionMatch || !actionMatch[1]) {
    throw new Error(`Keycloak login form not found for ${username}`);
  }
  const actionUrl = actionMatch[1].replaceAll("&amp;", "&");
  const formBody = new URLSearchParams({ username, password, credentialId: "" }).toString();

  const submitRes = await rawRequest(actionUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "Content-Length": String(Buffer.byteLength(formBody)),
      Cookie: cookieHeader(idpJar),
    },
    body: formBody,
  });
  if (submitRes.status < 300 || submitRes.status >= 400 || !submitRes.headers.location) {
    throw new Error(`Keycloak authentication rejected for ${username} (HTTP ${submitRes.status})`);
  }

  const cbRes = await rawRequest(submitRes.headers.location, {
    method: "GET",
    headers: { Cookie: cookieHeader(appJar) },
  });
  if (cbRes.status < 300 || cbRes.status >= 400) {
    throw new Error(`OIDC callback failed for ${username} (HTTP ${cbRes.status})`);
  }
  mergeCookies(appJar, cbRes.headers["set-cookie"]);

  const redeemBody = JSON.stringify({ version: 1, correlation_token: startDoc.correlation_token });
  const redeemRes = await rawRequest(`${baseUrl}/auth/oidc/tokens`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(redeemBody)),
      Cookie: cookieHeader(appJar),
      Origin: origin,
    },
    body: redeemBody,
  });
  if (redeemRes.status !== 200) {
    throw new Error(`OIDC token redemption failed for ${username} (HTTP ${redeemRes.status})`);
  }
  const tokenDoc = JSON.parse(redeemRes.body);
  const accessToken = tokenDoc.access_token;

  async function apiJson(path, { method = "GET", body, contextId } = {}) {
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const headers = {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      ...(contextId ? { "X-AiGuard-Context": contextId } : {}),
      ...(payload !== undefined
        ? { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(payload)) }
        : {}),
    };
    const res = await rawRequest(`${baseUrl}${path}`, { method, headers, body: payload });
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`${method} ${path} failed (${res.status}): ${res.body.slice(0, 240)}`);
    }
    return res.body ? JSON.parse(res.body) : null;
  }

  return { apiJson };
}

function cleanupOrphanPodmanDemoContainers() {
  try {
    const out = execFileSync("/opt/podman/bin/podman", ["ps", "-a", "--format", "{{.Names}}"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const stale = out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((name) => name.startsWith("ag-ps-") || name.startsWith("aiguard-ps-"));
    for (const name of stale) {
      execFileSync("/opt/podman/bin/podman", ["rm", "-f", name], { stdio: "ignore" });
    }
    return stale.length;
  } catch {
    return 0;
  }
}

async function seedTenantPolicyAndActivity(spec) {
  const password = resolveLocalPassword(spec.username);
  const { apiJson } = await loginOidcSession(LIVE_URL, spec.username, password);
  const identity = await apiJson("/api/v1/human/identity");
  const contexts = identity.contexts || [];

  const targetCtx = contexts.find(
    (c) =>
      c.mode === spec.mode &&
      (!spec.tenantId || c.tenant_id === spec.tenantId || c.organization_id === spec.tenantId),
  );
  if (!targetCtx) {
    throw new Error(
      `Context mode=${spec.mode} tenant=${spec.tenantId || "*"} not found for ${spec.username}`,
    );
  }
  const ctxId = targetCtx.id;

  // 1. Replace tenant egress policy with clean, realistic domain set (when requested)
  let seededHosts = 0;
  if (spec.egressDestinations && spec.egressDestinations.length > 0) {
    const inspection = await apiJson("/api/v1/egress/policies/inspect", {
      method: "POST",
      contextId: ctxId,
      body: { version: 1, selector: { kind: "tenant" } },
    });
    const nowMs = Date.now();
    await apiJson("/api/v1/egress/policies/replace", {
      method: "POST",
      contextId: ctxId,
      body: {
        version: 1,
        operation_id: crypto.randomUUID(),
        expected_scope: inspection.scope,
        selector: { kind: "tenant" },
        expected_revision: inspection.head.presence === "present" ? inspection.head.revision : 0,
        expected_epoch: inspection.head.presence === "present" ? inspection.head.epoch : 0,
        policy: {
          not_before_ms: nowMs,
          expires_at_ms: nowMs + 7 * 24 * 3_600_000,
          destinations: spec.egressDestinations.map((d) => ({
            name: d.host,
            port: d.port,
            transport: "connect_tcp_opaque",
          })),
          max_destinations: Math.max(16, spec.egressDestinations.length),
          max_resolution_ips: 8,
        },
        tenant_ceiling: null,
      },
    });
    seededHosts = spec.egressDestinations.length;
  }

  // 2. Run realistic audited dry-run simulations so charts & activity views are rich and meaningful
  let simulationsOk = 0;
  for (const sim of spec.simulations || []) {
    await apiJson("/api/v1/human/policy/simulate", {
      method: "POST",
      contextId: ctxId,
      body: { version: 1, ...sim },
    });
    simulationsOk += 1;
  }

  return {
    username: spec.username,
    tenantId: targetCtx.tenant_id,
    mode: targetCtx.mode,
    seededHosts,
    simulationsOk,
  };
}

const TENANT_SEED_PLAN = [
  {
    username: "admin",
    tenantId: "ai-guard-ovtp",
    mode: "administration",
    egressDestinations: [
      { host: "api.github.com", port: 443 },
      { host: "crates.io", port: 443 },
      { host: "registry.npmjs.org", port: 443 },
      { host: "api.typesafe.ai", port: 443 },
    ],
    simulations: [
      {
        kind: "action",
        action_kind: "process_exec",
        target: "git status --short",
        isolation_mode: "strict",
      },
      {
        kind: "action",
        action_kind: "network_connect",
        target: "169.254.169.254:80",
        isolation_mode: "strict",
      },
    ],
  },
  {
    username: "admin-entreprise-a",
    tenantId: "entreprise-a",
    mode: "administration",
    egressDestinations: [
      { host: "api.github.com", port: 443 },
      { host: "github.com", port: 443 },
      { host: "crates.io", port: 443 },
      { host: "registry.npmjs.org", port: 443 },
      { host: "api.openai.com", port: 443 },
      { host: "api.anthropic.com", port: 443 },
    ],
    simulations: [
      {
        kind: "action",
        action_kind: "process_exec",
        target: "cargo test --workspace --locked",
        isolation_mode: "strict",
      },
      {
        kind: "action",
        action_kind: "network_connect",
        target: "api.openai.com:443",
        isolation_mode: "strict",
      },
      {
        kind: "action",
        action_kind: "local_read",
        target: "/etc/shadow",
        isolation_mode: "strict",
      },
    ],
  },
  {
    username: "admin-entreprise-b",
    tenantId: "entreprise-b",
    mode: "administration",
    egressDestinations: [
      { host: "docs.rs", port: 443 },
      { host: "registry.npmjs.org", port: 443 },
    ],
    simulations: [
      {
        kind: "action",
        action_kind: "process_exec",
        target: "npm test -- --reporter=spec",
        isolation_mode: "strict",
      },
      {
        kind: "action",
        action_kind: "network_connect",
        target: "10.0.0.12:443",
        isolation_mode: "strict",
      },
    ],
  },
  {
    username: "user1",
    tenantId: "individuel-user1",
    mode: "personal",
    egressDestinations: [],
    simulations: [
      {
        kind: "action",
        action_kind: "process_exec",
        target: "ls -la /workspace",
        isolation_mode: "strict",
      },
    ],
  },
];

async function main() {
  console.log("[reset-and-seed] Checking shared Keycloak (read-only) & local ai-guard stacks...");
  const [kc, live, oss] = await Promise.all([
    rawRequest(KC_DISCOVERY_URL),
    rawRequest(`${LIVE_URL}/healthz`),
    rawRequest(`${OSS_URL}/healthz`),
  ]);
  if (kc.status !== 200) throw new Error(`Keycloak ovtp-ops unavailable (HTTP ${kc.status})`);
  if (live.status !== 200) throw new Error(`ai-guard-live unavailable (HTTP ${live.status})`);
  if (oss.status !== 200) throw new Error(`ai-guard-oss unavailable (HTTP ${oss.status})`);

  const removedContainers = cleanupOrphanPodmanDemoContainers();
  console.log(
    `[reset-and-seed] Health PASS (Keycloak=200, live=200, oss=200) · ovtp_ops_pg_data UNTOUCHED · orphan demo containers cleaned=${removedContainers}`,
  );

  for (const spec of TENANT_SEED_PLAN) {
    const res = await seedTenantPolicyAndActivity(spec);
    console.log(
      `[reset-and-seed] Seeded ${res.username} (${res.tenantId}, ${res.mode}): egress_hosts=${res.seededHosts}, audited_simulations=${res.simulationsOk}`,
    );
  }

  console.log("[reset-and-seed] DONE — clean realistic multi-tenant state ready for Playwright demo capture.");
}

main().catch((err) => {
  console.error("[reset-and-seed] ERROR:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
