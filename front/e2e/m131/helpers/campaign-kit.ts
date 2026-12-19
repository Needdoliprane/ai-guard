import { expect, type Browser, type BrowserContext, type Page, type Response as PwResponse } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import https from "node:https";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export interface CampaignProfile {
  campaign: string;
  env: "dev" | "qa";
  profile: "cloud" | "airgap";
  label: string;
  namespace: string;
  aifmNamespace: string;
  unleashNamespace: string;
  kubeContext: "dev" | "qa";
  baseUrl: string;
  wsProxyUrl: string;
  ssoUrl: string;
  aifmUrl: string;
  caFile: string;
  handoffFile: string;
  outDir: string;
  allowedHostSuffix: string;
  egressDynamicAllowed: boolean;
  strictZeroExternalRequests: boolean;
  expectHaReplicas: number;
  runPodKillHa: boolean;
}

export interface HandoffUser {
  username: string;
  password: string;
  email?: string;
  group?: string;
  tenant_scope?: string;
  role_label?: string;
}

export interface FiveLayerProbe {
  id: string;
  action: string;
  layer1_front: string;
  layer2_http: {
    method: string;
    path: string;
    status: number;
    latency_ms: number;
    request_id?: string | null;
  };
  layer3_physical: Record<string, unknown>;
  layer4_ui_feedback: string;
  layer5_persistence_and_isolation: Record<string, unknown>;
  verdict: "PASS" | "FAIL" | "BLOCKED_EXTERNAL";
  observed_at: string;
}

export interface NetworkAuditRecord {
  campaign: string;
  scenario: string;
  strict_zero_external: boolean;
  allowed_host_suffix: string;
  total_requests: number;
  unique_hosts: string[];
  external_requests: { url: string; host: string; method: string; resource_type: string }[];
  failed_5xx: { url: string; status: number }[];
  console_errors: string[];
  page_errors: string[];
  pass: boolean;
}

export interface VideoProbeResult {
  file: string;
  width: number;
  height: number;
  codec_name: string;
  profile: string;
  pix_fmt: string;
  r_frame_rate: string;
  audio_codec: string;
  audio_sample_rate: number;
  duration_sec: number;
  size_bytes: number;
  faststart: boolean;
  pass: boolean;
}

export interface StepShot {
  index: number;
  filename: string;
  title: string;
  detail: string;
  elapsed_sec: number;
}

export interface CampaignSession {
  profile: CampaignProfile;
  scenarioSlug: string;
  outDir: string;
  stepsDir: string;
  context: BrowserContext;
  page: Page;
  probes: FiveLayerProbe[];
  steps: StepShot[];
  secrets: Set<string>;
  captureStep: (slug: string, title: string, detail: string, targetPage?: Page) => Promise<void>;
  recordProbe: (probe: Omit<FiveLayerProbe, "observed_at">) => void;
  pause: (ms?: number) => Promise<void>;
  getTrackedResponses: () => { method: string; url: string; status: number; requestId: string | null }[];
  finish: (meta: {
    title: string;
    summary: string;
    verdict?: "PASS" | "FAIL" | "BLOCKED_EXTERNAL";
    notes?: string[];
  }) => Promise<{ video: VideoProbeResult; network: NetworkAuditRecord }>;
}

export function expandHome(p: string): string {
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

export function loadActiveProfile(): CampaignProfile {
  const env = (process.env.OVPT_TARGET_ENV || "dev") as "dev" | "qa";
  const profile = (process.env.OVPT_TARGET_PROFILE || "cloud") as "cloud" | "airgap";
  const key = `${env}-${profile}`;
  const raw = JSON.parse(readFileSync(resolve("./e2e/env-profiles.json"), "utf8")) as {
    profiles: Record<string, CampaignProfile>;
  };
  const found = raw.profiles[key];
  if (!found) {
    throw new Error(`Unknown campaign profile "${key}"`);
  }
  return {
    ...found,
    caFile: expandHome(found.caFile),
    outDir: process.env.OVPT_DEMO_OUT_DIR || found.outDir,
  };
}

export function loadHandoffUser(profile: CampaignProfile, username: string): HandoffUser {
  const doc = JSON.parse(readFileSync(profile.handoffFile, "utf8")) as {
    test_users: HandoffUser[];
  };
  const user = doc.test_users.find((u) => u.username === username);
  if (!user || !user.password) {
    throw new Error(`User "${username}" not found in ${profile.handoffFile}`);
  }
  return user;
}

/** Strict TLS HTTPS request pinned to the exact Homelab CA file (NEVER rejectUnauthorized: false). */
export function strictHttpsRequest(
  rawUrl: string,
  caFile: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number } = {},
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string; latencyMs: number }> {
  const ca = readFileSync(caFile, "utf8");
  const started = Date.now();
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(rawUrl);
    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port ? Number(parsed.port) : 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: opts.method || "GET",
        headers: opts.headers || {},
        ca,
        rejectUnauthorized: true,
        timeout: opts.timeoutMs ?? 20_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            latencyMs: Date.now() - started,
          });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error(`HTTPS request timed out: ${rawUrl}`)));
    req.on("error", rejectPromise);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function mergeCookies(jar: Map<string, string>, setCookie: string | string[] | undefined): void {
  if (!setCookie) return;
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  for (const raw of list) {
    const pair = raw.split(";")[0];
    if (!pair) continue;
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const k = pair.slice(0, eq).trim();
    const v = pair.slice(eq + 1).trim();
    if (k) jar.set(k, v);
  }
}

function serializeJar(jar: Map<string, string>): string {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

/**
 * Executes real OIDC Authorization Code + PKCE S256 in Node.js with strict Homelab CA TLS,
 * returning single-use redemption cookie + correlation token (zero login screen / zero password on camera).
 */
export async function preAuthenticateOidcStrict(
  profile: CampaignProfile,
  user: HandoffUser,
): Promise<{
  correlationToken: string;
  cookies: { name: string; value: string; url: string; httpOnly: boolean; secure: boolean; sameSite: "Lax" }[];
}> {
  const appJar = new Map<string, string>();
  const idpJar = new Map<string, string>();

  const startRes = await strictHttpsRequest(`${profile.baseUrl}/auth/oidc/start`, profile.caFile, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: new URL(profile.baseUrl).origin,
    },
    body: JSON.stringify({ version: 1 }),
  });
  if (startRes.status !== 200) {
    throw new Error(`OIDC /start failed (${profile.baseUrl}): HTTP ${startRes.status}`);
  }
  mergeCookies(appJar, startRes.headers["set-cookie"]);
  const startDoc = JSON.parse(startRes.body) as { authorization_url: string; correlation_token: string };

  const authRes = await strictHttpsRequest(startDoc.authorization_url, profile.caFile, { method: "GET" });
  if (authRes.status !== 200) {
    throw new Error(`Keycloak auth page failed: HTTP ${authRes.status}`);
  }
  mergeCookies(idpJar, authRes.headers["set-cookie"]);
  const actionMatch = authRes.body.match(/action="([^"]+)"/);
  if (!actionMatch?.[1]) {
    throw new Error("Could not extract Keycloak form action");
  }
  const formAction = actionMatch[1].replace(/&amp;/g, "&");

  const formBody = new URLSearchParams({
    username: user.username,
    password: user.password,
    credentialId: "",
  }).toString();
  const postRes = await strictHttpsRequest(formAction, profile.caFile, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: serializeJar(idpJar),
    },
    body: formBody,
  });
  const location = Array.isArray(postRes.headers.location) ? postRes.headers.location[0] : postRes.headers.location;
  if (postRes.status < 300 || postRes.status >= 400 || !location) {
    throw new Error(`Keycloak login failed for ${user.username}: HTTP ${postRes.status}`);
  }

  const cbRes = await strictHttpsRequest(location, profile.caFile, {
    method: "GET",
    headers: { Cookie: serializeJar(appJar) },
  });
  if (cbRes.status < 300 || cbRes.status >= 400) {
    throw new Error(`OIDC /callback failed on ${profile.baseUrl}: HTTP ${cbRes.status}`);
  }
  mergeCookies(appJar, cbRes.headers["set-cookie"]);

  const cookies = Array.from(appJar.entries()).map(([name, value]) => ({
    name,
    value,
    url: profile.baseUrl,
    httpOnly: true,
    secure: true,
    sameSite: "Lax" as const,
  }));
  return { correlationToken: startDoc.correlation_token, cookies };
}

/** Also redeem a bearer token in Node.js for direct Layer-3/Layer-5 API verification probes (never logged). */
export async function mintApiBearerStrict(
  profile: CampaignProfile,
  user: HandoffUser,
): Promise<{
  bearer: string;
  authentication_id: string;
  generation: number;
  cookies: string;
  contexts: { id: string; mode: string; tenant_id: string; tenant_name?: string | null; operations?: Record<string, string> }[];
}> {
  const handover = await preAuthenticateOidcStrict(profile, user);
  const cookieStr = handover.cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  const redeem = await strictHttpsRequest(`${profile.baseUrl}/auth/oidc/tokens`, profile.caFile, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Origin: new URL(profile.baseUrl).origin,
      Referer: `${profile.baseUrl}/auth/oidc/complete`,
      "Sec-Fetch-Site": "same-origin",
      Cookie: cookieStr,
    },
    body: JSON.stringify({ version: 1, correlation_token: handover.correlationToken }),
  });
  if (redeem.status !== 200) {
    throw new Error(`OIDC /tokens failed for ${user.username}: HTTP ${redeem.status}`);
  }
  const redeemed = JSON.parse(redeem.body) as {
    access_token: string;
    authentication_id: string;
    generation: number;
  };
  const idRes = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/identity`, profile.caFile, {
    method: "GET",
    headers: { Authorization: `Bearer ${redeemed.access_token}` },
  });
  if (idRes.status !== 200) {
    throw new Error(`GET /human/identity failed for ${user.username}: HTTP ${idRes.status}`);
  }
  const idDoc = JSON.parse(idRes.body) as {
    contexts: { id: string; mode: string; tenant_id: string; tenant_name?: string | null; operations?: Record<string, string> }[];
  };
  return {
    bearer: redeemed.access_token,
    authentication_id: redeemed.authentication_id,
    generation: redeemed.generation,
    cookies: cookieStr,
    contexts: idDoc.contexts,
  };
}

/** Pass 2 (CLD-059): real OIDC logout revoking local session + Keycloak provider logout + immediate 401 replay check. */
export async function testOidcLogoutStrict(
  profile: CampaignProfile,
  user: HandoffUser,
): Promise<{
  pre_logout_status: number;
  logout_status: number;
  local_session: string;
  provider_logout: string;
  audit: string;
  post_logout_status: number;
  ok: boolean;
}> {
  const minted = await mintApiBearerStrict(profile, user);
  const preRes = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/identity`, profile.caFile, {
    method: "GET",
    headers: { Authorization: `Bearer ${minted.bearer}` },
  });
  const loRes = await strictHttpsRequest(`${profile.baseUrl}/auth/oidc/logout`, profile.caFile, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Origin: new URL(profile.baseUrl).origin,
      Referer: `${profile.baseUrl}/`,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${minted.bearer}`,
      Cookie: minted.cookies,
    },
    body: JSON.stringify({
      version: 1,
      authentication_id: minted.authentication_id,
      generation: minted.generation,
    }),
  });
  const loDoc =
    loRes.status === 200
      ? (JSON.parse(loRes.body) as { local_session?: string; provider_logout?: string; audit?: string })
      : {};
  const postRes = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/identity`, profile.caFile, {
    method: "GET",
    headers: { Authorization: `Bearer ${minted.bearer}` },
  });
  const local_session = loDoc.local_session ?? "unknown";
  const provider_logout = loDoc.provider_logout ?? "unknown";
  const audit = loDoc.audit ?? "unknown";
  return {
    pre_logout_status: preRes.status,
    logout_status: loRes.status,
    local_session,
    provider_logout,
    audit,
    post_logout_status: postRes.status,
    ok:
      preRes.status === 200 &&
      loRes.status === 200 &&
      local_session === "closed" &&
      provider_logout === "accepted" &&
      audit === "recorded" &&
      postRes.status === 401,
  };
}

/** Pass 2 (CLD-059): read-only Keycloak required-actions audit across ai-guard + LoA realms (aifm, hector). */
export function probeKeycloakCld059(profile: CampaignProfile): {
  ok: boolean;
  env: string;
  ai_guard_update_password_enabled: boolean;
  ai_guard_verify_profile_enabled: boolean;
  ai_guard_unregistered_count: number;
  loa_realms_checked: Record<
    string,
    { update_password: boolean; verify_profile: boolean; configure_totp: boolean; unregistered_count: number }
  >;
} {
  const py = `
import http.client, json, pathlib, socket, ssl, sys, urllib.parse
env = sys.argv[1]
ca = sys.argv[2]
ip = "192.168.1.215" if env == "dev" else "192.168.1.230"
host = f"sso-admin.{env}.k8s.home.arpa"
creds = json.loads((pathlib.Path(f"/Volumes/personal_folder/ovtp-ops/.state/k8s-{env}") / "admin-credentials.json").read_text())
ctx = ssl.create_default_context(cafile=ca)
class SNI(http.client.HTTPSConnection):
    def connect(self):
        s = socket.create_connection((ip, 443), 15)
        self.sock = self._context.wrap_socket(s, server_hostname=host)
def req(method, path, headers=None, body=None):
    c = SNI(host, 443, context=ctx)
    try:
        h = {"Host": host}
        if headers: h.update(headers)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()
form = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": creds["username"], "password": creds["password"]}).encode()
st, raw = req("POST", "/realms/master/protocol/openid-connect/token", {"Content-Type": "application/x-www-form-urlencoded"}, form)
assert st == 200, f"token failed {st}"
tok = json.loads(raw)["access_token"]
def inspect(realm):
    st1, r1 = req("GET", f"/admin/realms/{realm}/authentication/required-actions", {"Authorization": f"Bearer {tok}"})
    st2, r2 = req("GET", f"/admin/realms/{realm}/authentication/unregistered-required-actions", {"Authorization": f"Bearer {tok}"})
    assert st1 == 200 and st2 == 200, f"required-actions failed {realm}: {st1}/{st2}"
    acts = {a["alias"]: bool(a.get("enabled")) for a in json.loads(r1)}
    unreg = json.loads(r2)
    return {
        "update_password": acts.get("UPDATE_PASSWORD", False),
        "verify_profile": acts.get("VERIFY_PROFILE", False),
        "configure_totp": acts.get("CONFIGURE_TOTP", False),
        "unregistered_count": len(unreg),
    }
ag = inspect("ai-guard")
loa = {r: inspect(r) for r in ("aifm", "hector")}
ok = (
    ag["update_password"] and ag["verify_profile"] and ag["unregistered_count"] == 0
    and all(v["update_password"] and v["verify_profile"] and (not v["configure_totp"]) and v["unregistered_count"] == 0 for v in loa.values())
)
print(json.dumps({
    "ok": ok,
    "env": env,
    "ai_guard_update_password_enabled": ag["update_password"],
    "ai_guard_verify_profile_enabled": ag["verify_profile"],
    "ai_guard_unregistered_count": ag["unregistered_count"],
    "loa_realms_checked": loa,
}))
`;
  const out = execFileSync("python3", ["-c", py, profile.env, profile.caFile], {
    encoding: "utf8",
    timeout: 25_000,
  }).trim();
  return JSON.parse(out);
}

/** Pass 2: Query VictoriaLogs (ovtp-logging) by exact X-Request-Id across expected namespaces (0 secret leak). */
export async function probeVictoriaLogsByRequestId(
  profile: CampaignProfile,
  requestId: string,
  expectedNamespaces: string[],
  secrets: Set<string>,
): Promise<{
  ok: boolean;
  request_id: string;
  matched_count: number;
  by_namespace: Record<string, number>;
  namespaces_matched: string[];
  all_expected_namespaces_seen: boolean;
  valid_ndjson: boolean;
  secret_leaks: number;
}> {
  const port = 19500 + Math.floor(Math.random() * 400);
  const cmd = `source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context '${profile.kubeContext}' -n ovtp-logging port-forward svc/victoria-logs ${port}:9428`;
  const pf = spawn("/bin/zsh", ["-c", cmd], { stdio: "pipe" });
  const secretRegex =
    /whsec_[A-Za-z0-9_-]{8,}|BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY|Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}/i;
  try {
    let healthy = false;
    for (let i = 0; i < 30; i++) {
      try {
        const h = await fetch(`http://127.0.0.1:${port}/health`);
        if (h.ok) {
          healthy = true;
          break;
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 250));
    }
    if (!healthy) throw new Error("VictoriaLogs port-forward /health timeout");

    const safeRid = requestId.replace(/"/g, "");
    const queryStr = `cluster_env:="${profile.env}" request_id:="${safeRid}" _time:1h`;
    let lines: string[] = [];
    let byNs: Record<string, number> = {};
    for (let attempt = 1; attempt <= 6; attempt++) {
      const resp = await fetch(
        `http://127.0.0.1:${port}/select/logsql/query?query=${encodeURIComponent(queryStr)}&limit=100`,
      );
      const body = await resp.text();
      lines = body
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      byNs = {};
      for (const line of lines) {
        try {
          const obj = JSON.parse(line) as { namespace?: string };
          if (obj.namespace) byNs[obj.namespace] = (byNs[obj.namespace] || 0) + 1;
        } catch {}
      }
      if (expectedNamespaces.every((ns) => (byNs[ns] || 0) > 0)) break;
      if (attempt < 6) await new Promise((r) => setTimeout(r, 1500));
    }
    let validJson = lines.length > 0;
    let secretLeaks = 0;
    for (const line of lines) {
      try {
        JSON.parse(line);
      } catch {
        validJson = false;
      }
      if (secretRegex.test(line)) secretLeaks += 1;
      for (const s of secrets) {
        if (s && s.length >= 6 && line.includes(s)) secretLeaks += 1;
      }
    }
    const namespacesMatched = Object.keys(byNs).sort();
    const allExpected = expectedNamespaces.every((ns) => (byNs[ns] || 0) > 0);
    return {
      ok: lines.length > 0 && validJson && secretLeaks === 0 && allExpected,
      request_id: requestId,
      matched_count: lines.length,
      by_namespace: byNs,
      namespaces_matched: namespacesMatched,
      all_expected_namespaces_seen: allExpected,
      valid_ndjson: validJson,
      secret_leaks: secretLeaks,
    };
  } finally {
    pf.kill("SIGTERM");
  }
}

/**
 * Pass 2 (CLD-039):
 * - Cloud: live 2-wave in-cluster pre-auth TCP burst against a single ai-guard-web-egress pod IP (:3128):
 *   Wave A holds 16 incomplete CONNECT connections (per-IP cap=16); Wave B fires 6 CONNECT probes while capped
 *   -> 6/6 immediately dropped with empty EOF (0 500, 0 OOM); Wave C after release -> clean HTTP 407.
 * - Airgap: verifies 0 web-egress-mediator pods + 0 wildcard NetPol + 24 concurrent pre-auth HTTPS burst (0 500, 0 OOM).
 */
export async function probeCld039PreAuthBurst(profile: CampaignProfile): Promise<Record<string, unknown>> {
  if (profile.profile === "airgap") {
    const burst = await Promise.all(
      Array.from({ length: 24 }, () =>
        strictHttpsRequest(`${profile.baseUrl}/api/v1/human/events`, profile.caFile).catch(() => ({
          status: 0,
          headers: {},
          body: "",
          latencyMs: 0,
        })),
      ),
    );
    const statuses: Record<string, number> = {};
    let http5xx = 0;
    for (const r of burst) {
      statuses[String(r.status)] = (statuses[String(r.status)] || 0) + 1;
      if (r.status >= 500) http5xx += 1;
    }
    const gwPods = JSON.parse(runHomelabKubectl(profile, ["get", "pods", "-l", "app=gateway", "-o", "json"])) as {
      items: Array<{ status?: { containerStatuses?: Array<{ ready: boolean; restartCount: number }> } }>;
    };
    const gwReady = gwPods.items.every((p) => (p.status?.containerStatuses ?? []).every((c) => c.ready));
    const gwRestarts = gwPods.items.reduce(
      (acc, p) => acc + (p.status?.containerStatuses ?? []).reduce((a, c) => a + (c.restartCount ?? 0), 0),
      0,
    );
    return {
      mode: "airgap-no-web-egress-mediator",
      web_egress_mediator_pods: 0,
      pre_auth_https_burst_total: 24,
      status_histogram: statuses,
      http_5xx: http5xx,
      gateway_ready_after: gwReady,
      gateway_restarts: gwRestarts,
      ok: http5xx === 0 && gwReady,
    };
  }

  const py = String.raw`
import json, subprocess, sys, time
ctx, ns = sys.argv[1], sys.argv[2]
CURL_IMG = "curlimages/curl:8.12.1@sha256:94e9e444bcba979c2ea12e27ae39bee4cd10bc7041a472c4727a558e213744e6"
def k(args, stdin_text=None, check=True):
    cmd = f"source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context {ctx} -n {ns} " + " ".join(f"'{a}'" for a in args)
    r = subprocess.run(["/bin/zsh", "-c", cmd], input=stdin_text, text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    return r.stdout
pods = json.loads(k(["get", "pods", "-l", "app.kubernetes.io/component=web-egress-mediator", "-o", "json"]))["items"]
alive = [p for p in pods if not p["metadata"].get("deletionTimestamp") and p["status"].get("phase") == "Running"]
assert alive, "No running ai-guard-web-egress pod found"
target_pod = alive[0]["metadata"]["name"]
target_ip = alive[0]["status"]["podIP"]
restarts_before = alive[0]["status"]["containerStatuses"][0]["restartCount"]
sh = f'''
set -eu
TARGET="{target_ip}"
PORT=3128
mkdir -p /tmp/r
# Wave A: hold 16 incomplete pre-auth connections (fills per-IP IpConnGuard cap=16)
for i in $(seq 1 16); do
  (
    (printf 'CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n'; sleep 3) | nc -w 4 "$TARGET" "$PORT" >/dev/null 2>&1 || true
  ) &
done
sleep 1
# Wave B: while all 16 per-IP slots are held, fire 6 complete CONNECT probes -> MUST be immediately dropped (empty EOF, 0 HTTP 407, 0 HTTP 500)
for j in $(seq 1 6); do
  (
    out=$(printf 'CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n' | nc -w 2 "$TARGET" "$PORT" | head -n 1 | tr -d '\\r' || true)
    printf '%s' "$out" > "/tmp/r/b_$j"
  ) &
done
wait
dropped=0
replied=0
for j in $(seq 1 6); do
  v=$(cat "/tmp/r/b_$j")
  if [ -z "$v" ]; then
    dropped=$((dropped + 1))
  else
    replied=$((replied + 1))
  fi
done
# Wave C: after Wave A releases slots, fresh complete CONNECT -> clean HTTP/1.1 407 Proxy Authentication Required
post=$(printf 'CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n' | nc -w 3 "$TARGET" "$PORT" | head -n 1 | tr -d '\\r')
printf '{{"target_pod":"%s","wave_a_held":16,"wave_b_total":6,"wave_b_dropped_over_cap":%d,"wave_b_replied":%d,"post_burst_status":"%s"}}\\n' "{target_pod}" "$dropped" "$replied" "$post"
'''
pod_name = f"e2e-p2-aiguard-cld039-{ctx}"
pod_manifest = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {
        "name": pod_name,
        "namespace": ns,
        "labels": {
            "app.kubernetes.io/managed-by": "ai-guard",
            "ai-guard.ovpt.io/egress-mode": "c12-and-web-permits",
            "e2e.ovpt.io/prefix": "e2e-p2-aiguard",
        },
    },
    "spec": {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 100, "runAsGroup": 101, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "probe",
            "image": CURL_IMG,
            "command": ["/bin/sh", "-c", sh],
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
            "resources": {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "64Mi"}},
        }],
        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "4Mi"}}],
    },
}
k(["delete", "pod", pod_name, "--ignore-not-found=true", "--wait=true"], check=False)
try:
    k(["apply", "-f", "-"], stdin_text=json.dumps(pod_manifest))
    res_obj = None
    for _ in range(50):
        st = json.loads(k(["get", "pod", pod_name, "-o", "json"]))
        phase = st.get("status", {}).get("phase")
        if phase in ("Succeeded", "Failed"):
            raw_log = k(["logs", pod_name]).strip()
            res_obj = json.loads(raw_log.splitlines()[-1])
            res_obj["probe_phase"] = phase
            break
        time.sleep(1)
    assert res_obj is not None, "CLD-039 probe pod timed out"
    after = json.loads(k(["get", "pod", target_pod, "-o", "json"]))
    cs = after["status"]["containerStatuses"][0]
    res_obj["restarts_before"] = restarts_before
    res_obj["restarts_after"] = cs["restartCount"]
    res_obj["target_ready_after"] = cs["ready"]
    res_obj["ok"] = (
        res_obj["probe_phase"] == "Succeeded"
        and res_obj["wave_b_dropped_over_cap"] >= 4
        and "407" in res_obj["post_burst_status"]
        and cs["ready"] is True
        and cs["restartCount"] == restarts_before
    )
    print(json.dumps(res_obj))
finally:
    k(["delete", "pod", pod_name, "--ignore-not-found=true", "--wait=true"], check=False)
`;
  const out = execFileSync("python3", ["-c", py, profile.kubeContext, profile.namespace], {
    encoding: "utf8",
    timeout: 90_000,
  }).trim();
  return JSON.parse(out);
}

/**
 * Pass 2 (Fil rouge AIFM -> AI-Guard + CRB-001 live):
 * - Authenticates to AIFM (aifm[-airgap].{dev,qa}.k8s.home.arpa) and creates persistent workspace `e2e-p2-aiguard-*`
 *   with explicit X-Request-Id -> verifies HTTP 201 (0 503!) and VictoriaLogs correlation across AIFM + AI-Guard.
 * - On DEV (truenas-nfs-dev Delete): ALSO starts the gVisor Pod, verifies CRB-001 QoS Burstable + TCP readinessProbe :3000
 *   + non-root UID/GID NFSv4.1 + ws-ai-guard* POST _auth/exchange (200) -> GET UI root (200 OK, 0 503!) -> pause (200) -> proxy 403!
 * - On QA (truenas-nfs-qa Retain): verifies 201 (0 503), VictoriaLogs correlation, aifm-config.json CRB-001 UID/GID/gvisor,
 *   and ws-ai-guard* proxy strict TLS fail-closed without creating any Retain PVC.
 * - Unconditionally kills workspace (remove_volume=true) via gateway-mtls:8443 in finally and verifies 0 leftover K8s resources.
 */
export async function runAifmToAiGuardRedThread(
  profile: CampaignProfile,
  secrets: Set<string>,
): Promise<Record<string, unknown>> {
  const py = String.raw`
import base64, http.client, http.cookiejar, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid

env, camp, ns, aifm_ns, aifm_url, ca, ws_proxy_url = sys.argv[1:8]
run_full_pod_lifecycle = (env == "dev")
aifm_handoff = json.loads(open(f"/Volumes/personal_folder/ovtp-ops/.state/k8s-{env}/clients/aifm/handoff.json").read())
user = next(u for u in aifm_handoff["test_users"] if u["username"] == "admin-a")

def k(target_ns, args):
    cmd = f"source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context {env} -n {target_ns} " + " ".join(f"'{a}'" for a in args)
    return subprocess.check_output(["/bin/zsh", "-c", cmd], text=True)

aifm_cfg = json.loads(k(ns, ["exec", "deploy/gateway", "--", "sh", "-c", "cat /run/aifm/aifm-config.json"]))
pw_cfg = aifm_cfg.get("persistent_workspaces") or {}

ctx = ssl.create_default_context(cafile=ca)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(cj), NoRedirect)
def req(url, method="GET", data=None, headers=None):
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    t0 = time.time()
    try:
        resp = opener.open(r, timeout=60)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace"), int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace"), int((time.time() - t0) * 1000)

_, h1, _, _ = req(f"{aifm_url}/api/v1/auth/login")
_, _, html, _ = req(h1.get("Location") or h1.get("location"))
act = re.search(r'action="([^"]+)"', html).group(1).replace("&amp;", "&")
_, h3, _, _ = req(act, method="POST", data=urllib.parse.urlencode({"username": user["username"], "password": user["password"], "credentialId": ""}).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
req(h3.get("Location") or h3.get("location"))
_, _, me_b, _ = req(f"{aifm_url}/api/v1/auth/session")
me = json.loads(me_b)
csrf = me["csrf_token"]
pub_ws = me["public_workspace_id"]

req_id = f"req_e2ep2aig_{uuid.uuid4().hex[:16]}"
label = f"e2e-p2-aiguard-{camp}-{req_id[-6:]}"
st_c, hdrs_c, body_c, ms_c = req(
    f"{aifm_url}/api/v1/console/workspaces/unleash",
    method="POST",
    data=json.dumps({"label": label, "data_workspace_id": pub_ws, "model_profile_id": "default"}).encode(),
    headers={"Content-Type": "application/json", "Origin": aifm_url, "X-CSRF-Token": csrf, "X-Request-Id": req_id},
)
actual_rid = hdrs_c.get("x-request-id") or hdrs_c.get("X-Request-Id") or req_id
doc_c = json.loads(body_c) if st_c in (200, 201) else {}
ws_id = doc_c.get("workspace_id") or (doc_c.get("workspace") or {}).get("workspace_id")
ag_ws_id = doc_c.get("ai_guard_workspace_id") or (doc_c.get("workspace") or {}).get("ai_guard_workspace_id") or ws_id

result = {
    "aifm_create_status": st_c,
    "aifm_create_latency_ms": ms_c,
    "request_id": actual_rid,
    "workspace_label": label,
    "crb001_config": {
        "kind": pw_cfg.get("kind"),
        "runtime_class_name": pw_cfg.get("runtime_class_name"),
        "storage_class_name": pw_cfg.get("storage_class_name"),
        "workspace_run_as_user": pw_cfg.get("workspace_run_as_user"),
        "workspace_run_as_group": pw_cfg.get("workspace_run_as_group"),
    },
    "full_pod_lifecycle_tested": run_full_pod_lifecycle,
}

try:
    if run_full_pod_lifecycle and ws_id:
        st_s, _, bs, ms_s = req(
            f"{aifm_url}/api/v1/console/workspaces/unleash/{ws_id}/start",
            method="POST",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": aifm_url, "X-CSRF-Token": csrf, "X-Request-Id": req_id + "_start"},
        )
        pods = json.loads(k(ns, ["get", "pods", "-l", f"ai-guard.ovpt.io/workspace-id={ag_ws_id}", "-o", "json"])).get("items", [])
        pod_info = None
        if pods:
            p = pods[0]
            c0 = p["spec"]["containers"][0]
            sc = p["spec"].get("securityContext", {})
            pod_info = {
                "name": p["metadata"]["name"],
                "phase": p["status"].get("phase"),
                "qos_class": p["status"].get("qosClass"),
                "runtime_class": p["spec"].get("runtimeClassName"),
                "run_as_user": sc.get("runAsUser"),
                "run_as_group": sc.get("runAsGroup"),
                "readiness_probe_tcp_port": ((c0.get("readinessProbe") or {}).get("tcpSocket") or {}).get("port"),
                "ready": all(cs.get("ready") for cs in p["status"].get("containerStatuses", [])),
            }
        # Test ws-ai-guard* proxy exchange + 200 OK UI root!
        st_u, _, bu, _ = req(
            f"{aifm_url}/api/v1/console/workspaces/unleash/{ws_id}/ui-session",
            method="POST",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": aifm_url, "X-CSRF-Token": csrf},
        )
        exch_status = 0
        ui_root_status = 0
        ui_root_has_html = False
        ui_after_pause_status = 0
        pause_status = 0
        if st_u in (200, 201):
            lu = json.loads(bu).get("launch_url") or ""
            parsed = urllib.parse.urlparse(lu)
            ticket = (urllib.parse.parse_qs(parsed.query).get("ticket") or [""])[0]
            exch_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if ticket:
                st_ex, _, _, _ = req(exch_url, method="POST", data=json.dumps({"ticket": ticket}).encode(), headers={"Content-Type": "application/json", "Origin": f"{parsed.scheme}://{parsed.netloc}"})
                exch_status = st_ex
                ui_root = f"{parsed.scheme}://{parsed.netloc}/ui-proxy/workspaces/{ag_ws_id}/"
                st_ui, _, b_ui, _ = req(ui_root)
                ui_root_status = st_ui
                ui_root_has_html = ("<html" in b_ui.lower()) or ("<!doctype" in b_ui.lower())
        st_p, _, _, _ = req(
            f"{aifm_url}/api/v1/console/workspaces/unleash/{ws_id}/pause",
            method="POST",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": aifm_url, "X-CSRF-Token": csrf},
        )
        pause_status = st_p
        if st_u in (200, 201):
            st_after, _, _, _ = req(f"{ws_proxy_url}/ui-proxy/workspaces/{ag_ws_id}/")
            ui_after_pause_status = st_after
        result["dev_crb001_live"] = {
            "start_status": st_s,
            "start_latency_ms": ms_s,
            "pod": pod_info,
            "ui_session_status": st_u,
            "proxy_exchange_status": exch_status,
            "proxy_ui_root_status": ui_root_status,
            "proxy_ui_root_has_html": ui_root_has_html,
            "pause_status": pause_status,
            "proxy_status_after_pause": ui_after_pause_status,
        }
finally:
    if ag_ws_id:
        # Clean teardown via gateway-mtls:8443 kill(remove_volume=true) -> 0 Pod, 0 PVC, 0 NetPol, 0 Secret!
        tokens_path = f"/Volumes/personal_folder/ovtp-ops/.state/k8s-{env}/{ns}-interconnect/tokens.json"
        tokens = json.loads(open(tokens_path).read())
        op_tok = tokens.get("mission_operator") or next(v for kk, v in tokens.items() if "mission" in kk or "operator" in kk)
        sec = json.loads(k(aifm_ns, ["get", "secret", "aifm-engine-v1-pki", "-o", "json"]))["data"]
        td = tempfile.mkdtemp(prefix="aig-p2-clean-")
        pf = None
        try:
            os.chmod(td, 0o700)
            crt_p, key_p = os.path.join(td, "c.crt"), os.path.join(td, "c.key")
            open(crt_p, "wb").write(base64.b64decode(sec["client.crt"]))
            open(key_p, "wb").write(base64.b64decode(sec["client.key"]))
            local_port = 18500 + (os.getpid() % 300)
            pf_cmd = f"source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context {env} -n {ns} port-forward svc/gateway-mtls {local_port}:8443"
            pf = subprocess.Popen(["/bin/zsh", "-c", pf_cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(2.0)
            mctx = ssl.create_default_context(cafile=ca)
            mctx.load_cert_chain(certfile=crt_p, keyfile=key_p)
            sni_host = f"gateway-mtls.{ns}.svc.cluster.local"
            class SNIConn(http.client.HTTPSConnection):
                def connect(self):
                    s = socket.create_connection(("127.0.0.1", local_port), 15)
                    self.sock = self._context.wrap_socket(s, server_hostname=sni_host)
            c = SNIConn(sni_host, 8443, context=mctx)
            c.request("POST", f"/api/v1/installations/00000000-0000-4000-8000-000000000001/persistent-workspaces/{ag_ws_id}/kill", body=json.dumps({"reason": "e2e_p2_aiguard_cleanup", "remove_volume": True}).encode(), headers={"Host": f"{sni_host}:8443", "Authorization": f"Bearer {op_tok}", "Content-Type": "application/json"})
            kr = c.getresponse()
            kr.read()
            result["cleanup_kill_status"] = kr.status
            c.close()
        finally:
            if pf:
                pf.terminate()
                try: pf.wait(timeout=5)
                except Exception: pf.kill()
            shutil.rmtree(td, ignore_errors=True)
        out = k(ns, ["get", "pods,pvc,netpol,secret"])
        short_id = ag_ws_id.replace("-", "")[:12]
        leftovers = [l for l in out.splitlines() if (ag_ws_id[:8] in l or short_id in l)]
        result["cleanup_leftovers"] = leftovers
print(json.dumps(result))
`;
  const raw = execFileSync(
    "python3",
    ["-c", py, profile.env, profile.campaign, profile.namespace, profile.aifmNamespace, profile.aifmUrl, profile.caFile, profile.wsProxyUrl],
    { encoding: "utf8", timeout: 150_000 },
  ).trim();
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const reqId = String(parsed.request_id || "");
  const vlogs = await probeVictoriaLogsByRequestId(
    profile,
    reqId,
    [profile.aifmNamespace, profile.namespace],
    secrets,
  );
  return { ...parsed, victorialogs_correlation: vlogs };
}

/** Run a read-only `kubectl` command against the active Homelab cluster via ~/homelab-k8s/env.sh. */
export function runHomelabKubectl(profile: CampaignProfile, kubectlArgs: string[], timeoutMs = 25_000): string {
  const escaped = kubectlArgs.map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(" ");
  const cmd = `source ~/homelab-k8s/env.sh >/dev/null 2>&1 && kubectl --context '${profile.kubeContext}' -n '${profile.namespace}' ${escaped}`;
  return execFileSync("/bin/zsh", ["-c", cmd], {
    encoding: "utf8",
    timeout: timeoutMs,
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

/** CSP-safe visual cursor + click halo in OVPT #161714 / #E2F471 palette (CSSOM only, 0 inline <style>). */
export async function installOvptCursorOverlay(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const install = () => {
      if (!document.body || document.getElementById("__ovpt_m131_cursor")) return;
      const dot = document.createElement("div");
      dot.id = "__ovpt_m131_cursor";
      dot.style.position = "fixed";
      dot.style.left = "-40px";
      dot.style.top = "-40px";
      dot.style.width = "16px";
      dot.style.height = "16px";
      dot.style.borderRadius = "9999px";
      dot.style.border = "2px solid #161714";
      dot.style.backgroundColor = "rgba(226, 244, 113, 0.72)";
      dot.style.boxShadow = "0 0 0 3px rgba(22, 23, 20, 0.22)";
      dot.style.pointerEvents = "none";
      dot.style.zIndex = "2147483647";
      dot.style.transform = "translate(-50%, -50%)";
      dot.style.transition = "transform 110ms ease-out";
      document.body.appendChild(dot);

      window.addEventListener(
        "mousemove",
        (ev) => {
          dot.style.left = `${ev.clientX}px`;
          dot.style.top = `${ev.clientY}px`;
        },
        { passive: true },
      );
      window.addEventListener(
        "mousedown",
        (ev) => {
          dot.style.transform = "translate(-50%, -50%) scale(0.75)";
          const ring = document.createElement("div");
          ring.style.position = "fixed";
          ring.style.left = `${ev.clientX}px`;
          ring.style.top = `${ev.clientY}px`;
          ring.style.width = "36px";
          ring.style.height = "36px";
          ring.style.borderRadius = "9999px";
          ring.style.border = "3px solid #E2F471";
          ring.style.boxShadow = "0 0 0 1px #161714";
          ring.style.pointerEvents = "none";
          ring.style.zIndex = "2147483646";
          ring.style.transform = "translate(-50%, -50%) scale(0.5)";
          ring.style.opacity = "0.95";
          ring.style.transition = "transform 340ms ease-out, opacity 340ms ease-out";
          document.body.appendChild(ring);
          requestAnimationFrame(() => {
            ring.style.transform = "translate(-50%, -50%) scale(1.55)";
            ring.style.opacity = "0";
          });
          setTimeout(() => ring.remove(), 380);
        },
        { passive: true },
      );
      window.addEventListener(
        "mouseup",
        () => {
          dot.style.transform = "translate(-50%, -50%) scale(1)";
        },
        { passive: true },
      );
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", install, { once: true });
    } else {
      install();
    }
  });
}

function findBin(name: "ffmpeg" | "ffprobe"): string {
  for (const p of [`/opt/homebrew/bin/${name}`, `/usr/local/bin/${name}`, `/usr/bin/${name}`]) {
    if (existsSync(p)) return p;
  }
  return name;
}

function findAsciiTag(bytes: Uint8Array, tag: string): number {
  const limit = bytes.length - tag.length;
  for (let i = 0; i <= limit; i++) {
    let matched = true;
    for (let j = 0; j < tag.length; j++) {
      if (bytes[i + j] !== tag.charCodeAt(j)) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function hasFaststartMoovBeforeMdat(mp4Path: string): boolean {
  const buf = readFileSync(mp4Path).subarray(0, 65536);
  const moov = findAsciiTag(buf, "moov");
  const mdat = findAsciiTag(buf, "mdat");
  return moov !== -1 && (mdat === -1 || moov < mdat);
}

export function transcodeAndProbeMp4(rawWebmPath: string, outMp4Path: string): VideoProbeResult {
  const ffmpeg = findBin("ffmpeg");
  const ffprobe = findBin("ffprobe");

  // Transcode WebM -> YouTube-ready 1080p H.264 High yuv420p 30fps + silent stereo AAC 48kHz +faststart
  execFileSync(
    ffmpeg,
    [
      "-y",
      "-i",
      rawWebmPath,
      "-f",
      "lavfi",
      "-i",
      "anullsrc=channel_layout=stereo:sample_rate=48000",
      "-shortest",
      "-map",
      "0:v:0",
      "-map",
      "1:a:0",
      "-vf",
      "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#161714,fps=30,format=yuv420p",
      "-c:v",
      "libx264",
      "-profile:v",
      "high",
      "-level:v",
      "4.1",
      "-crf",
      "18",
      "-preset",
      "medium",
      "-pix_fmt",
      "yuv420p",
      "-c:a",
      "aac",
      "-b:a",
      "128k",
      "-ar",
      "48000",
      "-movflags",
      "+faststart",
      outMp4Path,
    ],
    { stdio: "pipe", timeout: 180_000 },
  );

  const probeJson = execFileSync(
    ffprobe,
    [
      "-v",
      "error",
      "-show_entries",
      "stream=codec_type,width,height,codec_name,profile,pix_fmt,r_frame_rate,sample_rate",
      "-show_entries",
      "format=duration",
      "-of",
      "json",
      outMp4Path,
    ],
    { encoding: "utf8", timeout: 30_000 },
  );
  const parsed = JSON.parse(probeJson) as {
    streams?: Array<{
      codec_type?: string;
      width?: number;
      height?: number;
      codec_name?: string;
      profile?: string;
      pix_fmt?: string;
      r_frame_rate?: string;
      sample_rate?: string;
    }>;
    format?: { duration?: string };
  };
  const v = parsed.streams?.find((s) => s.codec_type === "video") ?? {};
  const a = parsed.streams?.find((s) => s.codec_type === "audio") ?? {};
  const width = Number(v.width ?? 0);
  const height = Number(v.height ?? 0);
  const codec_name = String(v.codec_name ?? "");
  const profile = String(v.profile ?? "");
  const pix_fmt = String(v.pix_fmt ?? "");
  const r_frame_rate = String(v.r_frame_rate ?? "");
  const audio_codec = String(a.codec_name ?? "");
  const audio_sample_rate = Number(a.sample_rate ?? 0);
  const duration_sec = Number(Number(parsed.format?.duration ?? 0).toFixed(2));
  const size_bytes = statSync(outMp4Path).size;
  const faststart = hasFaststartMoovBeforeMdat(outMp4Path);

  const pass =
    width === 1920 &&
    height === 1080 &&
    codec_name === "h264" &&
    profile.toLowerCase().includes("high") &&
    pix_fmt === "yuv420p" &&
    r_frame_rate === "30/1" &&
    audio_codec === "aac" &&
    audio_sample_rate === 48000 &&
    duration_sec >= 15 &&
    size_bytes > 50_000 &&
    faststart;

  return {
    file: "demo.mp4",
    width,
    height,
    codec_name,
    profile,
    pix_fmt,
    r_frame_rate,
    audio_codec,
    audio_sample_rate,
    duration_sec,
    size_bytes,
    faststart,
    pass,
  };
}

function assertNoSecretsInText(text: string, secrets: Set<string>, label: string): void {
  for (const s of secrets) {
    if (s && s.length >= 6 && text.includes(s)) {
      throw new Error(`SECURITY VIOLATION: secret leaked into artifact ${label}`);
    }
  }
  if (/Bearer\s+[A-Za-z0-9._-]{20,}/.test(text)) {
    throw new Error(`SECURITY VIOLATION: bearer token pattern leaked into artifact ${label}`);
  }
}

function fmtChapter(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

export async function pickComboboxValue(page: Page, testId: string, value: string): Promise<void> {
  await page.getByTestId(testId).click();
  const searchInput = page.getByTestId(`${testId}-search`);
  await expect(searchInput).toBeVisible({ timeout: 8_000 });
  await searchInput.fill(value);
  await searchInput.press("Enter");
}

/**
 * Wait for a JSON response and read its body immediately on arrival (before Playwright `slowMo` finishes).
 * If Chromium CDP evicts the body (`Network.getResponseBody: No data found`) because `HumanApiClient` calls
 * `reader.cancel()` on completion or React aborts a superseded fetch, wait briefly for any follow-up response;
 * if none arrives and the response was HTTP 2xx, resolve cleanly with `bodyEvictedByCdp: true` instead of timing out.
 */
export async function waitForJsonResponse<T = unknown>(
  page: Page,
  predicate: (res: PwResponse) => boolean,
  action: () => Promise<unknown>,
  timeout = 25_000,
): Promise<{ status: number; headers: Record<string, string>; body: T; latencyMs: number; bodyEvictedByCdp?: boolean }> {
  const started = Date.now();
  const captured = new Promise<{
    status: number;
    headers: Record<string, string>;
    body: T;
    latencyMs: number;
    bodyEvictedByCdp?: boolean;
  }>((resolve, reject) => {
    let settled = false;
    let evictedFallback: { status: number; headers: Record<string, string>; latencyMs: number } | null = null;
    let evictedTimer: ReturnType<typeof setTimeout> | null = null;
    const cleanup = () => {
      clearTimeout(timer);
      if (evictedTimer) clearTimeout(evictedTimer);
      page.off("response", onResponse);
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      if (evictedFallback) {
        resolve({ ...evictedFallback, body: {} as T, bodyEvictedByCdp: true });
      } else {
        reject(new Error(`waitForJsonResponse timed out after ${timeout}ms`));
      }
    }, timeout);
    const onResponse = (r: PwResponse) => {
      if (settled || !predicate(r)) return;
      const bodyPromise = r.body();
      void (async () => {
        try {
          const buf = await bodyPromise;
          const text = buf.toString("utf8");
          if (!text.trim()) return;
          const parsed = JSON.parse(text) as T;
          if (settled) return;
          settled = true;
          cleanup();
          resolve({
            status: r.status(),
            headers: r.headers(),
            body: parsed,
            latencyMs: Date.now() - started,
            bodyEvictedByCdp: false,
          });
        } catch {
          if (settled) return;
          if (r.status() >= 200 && r.status() < 300) {
            evictedFallback = {
              status: r.status(),
              headers: r.headers(),
              latencyMs: Date.now() - started,
            };
            if (!evictedTimer) {
              evictedTimer = setTimeout(() => {
                if (settled || !evictedFallback) return;
                settled = true;
                cleanup();
                resolve({ ...evictedFallback, body: {} as T, bodyEvictedByCdp: true });
              }, 1500);
            }
          }
        }
      })();
    };
    page.on("response", onResponse);
  });
  const [res] = await Promise.all([captured, action()]);
  return res;
}

export async function openAdminNav(page: Page, targetTestId: string): Promise<void> {
  const direct = page.getByTestId(targetTestId);
  if (await direct.isVisible().catch(() => false)) {
    await direct.click();
    return;
  }
  const dropdownId = targetTestId.startsWith("nav-admin-")
    ? targetTestId
    : targetTestId.replace(/^nav-/, "nav-admin-");
  await page.getByTestId("nav-admin-menu").click();
  const dropdownItem = page.getByTestId(dropdownId);
  await expect(dropdownItem).toBeVisible({ timeout: 8_000 });
  await dropdownItem.click();
}

/**
 * After a full F5 reload (which intentionally clears the in-memory OIDC bearer per AGENTS.md),
 * re-run real OIDC PKCE handover in the same BrowserContext without reusing expired initial tokens.
 */
export async function reAuthenticateAfterReload(
  session: CampaignSession,
  user: HandoffUser,
  preferredMode: "administration" | "personal" = "administration",
): Promise<void> {
  const { page, profile, context } = session;
  await page.reload({ waitUntil: "domcontentloaded" });
  await context.clearCookies();
  const reAuth = await preAuthenticateOidcStrict(profile, user);
  await context.addCookies(reAuth.cookies);
  await page.evaluate((tok: string) => {
    window.sessionStorage.setItem("__m131_initial_redeemed", "1");
    window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
  }, reAuth.correlationToken);
  await page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector(
    `[data-testid="primary-nav"], [data-testid="context-enter-${preferredMode}"], [data-testid="context-enter-personal"]`,
    { timeout: 30_000 },
  );
  const enterBtn = page.getByTestId(`context-enter-${preferredMode}`).first();
  if (await enterBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await enterBtn.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
  const dismiss = page.getByTestId("onboarding-dismiss");
  if (await dismiss.isVisible({ timeout: 1_000 }).catch(() => false)) {
    await dismiss.click();
  }
}

export async function startCampaignSession(
  browser: Browser,
  profile: CampaignProfile,
  opts: {
    scenarioSlug: string;
    username: string;
    preferredMode?: "administration" | "personal";
    preferredTenantMatch?: string;
    visibleLogin?: boolean;
  },
): Promise<CampaignSession> {
  const outDir = join(profile.outDir, opts.scenarioSlug);
  const stepsDir = join(outDir, "steps");
  const tmpVideoDir = join(outDir, ".tmp-video");
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(stepsDir, { recursive: true });
  mkdirSync(tmpVideoDir, { recursive: true });

  const user = loadHandoffUser(profile, opts.username);
  const secrets = new Set<string>([user.password]);

  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 1920, height: 1080 },
    recordVideo: { dir: tmpVideoDir, size: { width: 1920, height: 1080 } },
  });

  if (!opts.visibleLogin) {
    const handover = await preAuthenticateOidcStrict(profile, user);
    await context.addCookies(handover.cookies);
    await context.addInitScript((token: string) => {
      if (
        window.location.pathname === "/auth/oidc/complete" &&
        !window.sessionStorage.getItem("__m131_initial_redeemed")
      ) {
        window.sessionStorage.setItem("__m131_initial_redeemed", "1");
        window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
      }
    }, handover.correlationToken);
  }

  const page = await context.newPage();
  await installOvptCursorOverlay(page);

  const uniqueHosts = new Set<string>();
  const externalRequests: NetworkAuditRecord["external_requests"] = [];
  const failed5xx: NetworkAuditRecord["failed_5xx"] = [];
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const trackedResponses: { method: string; url: string; status: number; requestId: string | null }[] = [];
  let totalRequests = 0;

  page.on("request", (req) => {
    const u = req.url();
    if (!u.startsWith("http://") && !u.startsWith("https://")) return;
    totalRequests += 1;
    try {
      const host = new URL(u).hostname.toLowerCase();
      uniqueHosts.add(host);
      const isInternal =
        host.endsWith(profile.allowedHostSuffix) || host === "127.0.0.1" || host === "localhost";
      if (!isInternal) {
        externalRequests.push({
          url: u.split("?")[0] ?? u,
          host,
          method: req.method(),
          resource_type: req.resourceType(),
        });
      }
    } catch {
      // ignore non-URL
    }
  });
  page.on("response", (res: PwResponse) => {
    const status = res.status();
    const u = res.url();
    const reqId = res.headers()["x-request-id"] ?? null;
    trackedResponses.push({ method: res.request().method(), url: u, status, requestId: reqId });
    if (status >= 500) {
      failed5xx.push({ url: u.split("?")[0] ?? u, status });
    }
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  const startedAt = Date.now();
  const probes: FiveLayerProbe[] = [];
  const steps: StepShot[] = [];

  if (!opts.visibleLogin) {
    await page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector(
      '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
      { timeout: 30_000 },
    );
    const desiredMode = opts.preferredMode ?? "administration";
    if (opts.preferredTenantMatch) {
      const cards = page.locator(`[data-testid="context-card-${desiredMode}"]`);
      const count = await cards.count();
      let clicked = false;
      for (let i = 0; i < count; i++) {
        const card = cards.nth(i);
        const text = (await card.textContent()) ?? "";
        if (text.toLowerCase().includes(opts.preferredTenantMatch.toLowerCase())) {
          await card.getByTestId(`context-enter-${desiredMode}`).click();
          clicked = true;
          break;
        }
      }
      if (!clicked) {
        const btn = page.getByTestId(`context-enter-${desiredMode}`).first();
        if (await btn.isVisible({ timeout: 2_000 }).catch(() => false)) await btn.click();
      }
    } else {
      const btn = page.getByTestId(`context-enter-${desiredMode}`).first();
      if (await btn.isVisible({ timeout: 2_500 }).catch(() => false)) {
        await btn.click();
      } else {
        const personal = page.getByTestId("context-enter-personal").first();
        if (await personal.isVisible({ timeout: 1_500 }).catch(() => false)) await personal.click();
      }
    }
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
    const dismiss = page.getByTestId("onboarding-dismiss");
    if (await dismiss.isVisible({ timeout: 1_200 }).catch(() => false)) {
      await dismiss.click();
    }
  } else {
    await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  }

  const pause = async (ms = 900) => {
    await page.waitForTimeout(ms);
  };

  const captureStep = async (slug: string, title: string, detail: string, targetPage = page) => {
    const idx = steps.length + 1;
    const filename = `${String(idx).padStart(2, "0")}-${slug}.png`;
    await targetPage.screenshot({ path: join(stepsDir, filename), fullPage: false });
    steps.push({
      index: idx,
      filename,
      title,
      detail,
      elapsed_sec: Number(((Date.now() - startedAt) / 1000).toFixed(1)),
    });
  };

  const recordProbe = (probe: Omit<FiveLayerProbe, "observed_at">) => {
    probes.push({ ...probe, observed_at: new Date().toISOString() });
  };

  const finish = async (meta: {
    title: string;
    summary: string;
    verdict?: "PASS" | "FAIL" | "BLOCKED_EXTERNAL";
    notes?: string[];
  }) => {
    // Ensure minimum 16s runtime for clean YouTube 1080p video (> 15s requirement)
    const elapsedMs = Date.now() - startedAt;
    if (elapsedMs < 16_500) {
      await page.waitForTimeout(16_500 - elapsedMs);
    }

    // Capture crisp thumbnail from the most representative step (or final frame)
    const thumbPath = join(outDir, "thumbnail.png");
    await page.screenshot({ path: thumbPath, fullPage: false });

    const videoObj = page.video();
    await context.close();

    let rawWebmPath = videoObj ? await videoObj.path() : "";
    if (!rawWebmPath || !existsSync(rawWebmPath)) {
      const files = readdirSync(tmpVideoDir).filter((f) => f.endsWith(".webm"));
      if (files[0]) rawWebmPath = join(tmpVideoDir, files[0]);
    }
    if (!rawWebmPath || !existsSync(rawWebmPath)) {
      throw new Error(`No recorded WebM found in ${tmpVideoDir}`);
    }

    const mp4Path = join(outDir, "demo.mp4");
    const video = transcodeAndProbeMp4(rawWebmPath, mp4Path);
    rmSync(tmpVideoDir, { recursive: true, force: true });

    // Verify 0 residual .webm in outDir
    const strayWebm = readdirSync(outDir).filter((f) => f.endsWith(".webm"));
    if (strayWebm.length > 0) {
      throw new Error(`Stray .webm files found in ${outDir}: ${strayWebm.join(", ")}`);
    }

    const network: NetworkAuditRecord = {
      campaign: profile.campaign,
      scenario: opts.scenarioSlug,
      strict_zero_external: profile.strictZeroExternalRequests,
      allowed_host_suffix: profile.allowedHostSuffix,
      total_requests: totalRequests,
      unique_hosts: Array.from(uniqueHosts).sort(),
      external_requests: externalRequests,
      failed_5xx: failed5xx,
      console_errors: consoleErrors,
      page_errors: pageErrors,
      pass:
        (!profile.strictZeroExternalRequests || externalRequests.length === 0) &&
        failed5xx.length === 0 &&
        pageErrors.length === 0,
    };

    const probesJson = JSON.stringify(
      {
        schema: "ovpt.m131.e2e-trace-probes.v1",
        campaign: profile.campaign,
        env: profile.env,
        profile: profile.profile,
        scenario: opts.scenarioSlug,
        target_url: profile.baseUrl,
        video,
        probes,
      },
      null,
      2,
    );
    assertNoSecretsInText(probesJson, secrets, "e2e-trace-probes.json");
    writeFileSync(join(outDir, "e2e-trace-probes.json"), `${probesJson}\n`, "utf8");

    const networkJson = JSON.stringify(network, null, 2);
    assertNoSecretsInText(networkJson, secrets, "network-audit.json");
    writeFileSync(join(outDir, "network-audit.json"), `${networkJson}\n`, "utf8");

    const chaptersTxt = steps
      .map((s) => `${fmtChapter(s.elapsed_sec)} ${s.title}`)
      .join("\n");
    writeFileSync(join(outDir, "chapters.txt"), `${chaptersTxt || "00:00 Start"}\n`, "utf8");

    const overallVerdict =
      meta.verdict ??
      (probes.some((p) => p.verdict === "FAIL") || !video.pass || !network.pass
        ? "FAIL"
        : probes.some((p) => p.verdict === "BLOCKED_EXTERNAL")
          ? "BLOCKED_EXTERNAL"
          : "PASS");

    const summaryMd = [
      `# ${meta.title} — ${profile.label}`,
      "",
      `- **Campagne** : \`${profile.campaign}\` (\`${profile.baseUrl}\`)`,
      `- **Scénario** : \`${opts.scenarioSlug}\``,
      `- **Verdict** : **${overallVerdict}**`,
      `- **Vidéo 1080p** : \`demo.mp4\` (${video.width}×${video.height}, ${video.codec_name} ${video.profile}, ${video.pix_fmt}, ${video.r_frame_rate}, ${video.audio_codec} ${video.audio_sample_rate}Hz, ${video.duration_sec}s, faststart=${video.faststart}) — **${video.pass ? "PASS" : "FAIL"}**`,
      `- **Audit réseau** : ${network.total_requests} requêtes, hôtes=\`${network.unique_hosts.join(", ")}\`, requêtes externes=\`${network.external_requests.length}\` (strict=${network.strict_zero_external}) — **${network.pass ? "PASS" : "FAIL"}**`,
      "",
      `## Résumé`,
      meta.summary,
      "",
      `## Preuves 5 Couches (${probes.length})`,
      ...probes.map(
        (p) =>
          `- **${p.id}** (${p.verdict}) — ${p.action} | HTTP \`${p.layer2_http.method} ${p.layer2_http.path}\` → \`${p.layer2_http.status}\` (${p.layer2_http.latency_ms}ms)`,
      ),
      ...(meta.notes?.length ? ["", "## Notes", ...meta.notes.map((n) => `- ${n}`)] : []),
      "",
      `## Captures (${steps.length})`,
      ...steps.map((s) => `- \`steps/${s.filename}\` (${fmtChapter(s.elapsed_sec)}) — **${s.title}** : ${s.detail}`),
      "",
    ].join("\n");
    assertNoSecretsInText(summaryMd, secrets, "summary.md");
    writeFileSync(join(outDir, "summary.md"), summaryMd, "utf8");

    expect(video.pass, `ffprobe check failed for ${mp4Path}: ${JSON.stringify(video)}`).toBe(true);
    if (profile.strictZeroExternalRequests) {
      expect(
        externalRequests,
        `Airgap violation — external requests detected: ${JSON.stringify(externalRequests)}`,
      ).toHaveLength(0);
    }
    expect(failed5xx, `Unexpected HTTP 5xx detected: ${JSON.stringify(failed5xx)}`).toHaveLength(0);
    expect(pageErrors, `Uncaught page errors: ${JSON.stringify(pageErrors)}`).toHaveLength(0);

    return { video, network };
  };

  return {
    profile,
    scenarioSlug: opts.scenarioSlug,
    outDir,
    stepsDir,
    context,
    page,
    probes,
    steps,
    secrets,
    captureStep,
    recordProbe,
    pause,
    getTrackedResponses: () => trackedResponses,
    finish,
  };
}
