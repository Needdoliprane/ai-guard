import { expect, type Browser, type BrowserContext, type Page, type Response as PwResponse } from "@playwright/test";
import { execFileSync } from "node:child_process";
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
): Promise<{ bearer: string; contexts: { id: string; mode: string; tenant_id: string; tenant_name?: string | null; operations?: Record<string, string> }[] }> {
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
  const redeemed = JSON.parse(redeem.body) as { access_token: string };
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
  return { bearer: redeemed.access_token, contexts: idDoc.contexts };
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
 * Wait for a JSON response and read its body immediately on arrival (before Playwright `slowMo` finishes),
 * avoiding Chromium CDP `Network.getResponseBody: No data found` eviction under human-paced `slowMo`.
 */
export async function waitForJsonResponse<T = unknown>(
  page: Page,
  predicate: (res: PwResponse) => boolean,
  action: () => Promise<unknown>,
  timeout = 25_000,
): Promise<{ status: number; headers: Record<string, string>; body: T; latencyMs: number }> {
  const started = Date.now();
  const captured = page
    .waitForResponse((r) => predicate(r), { timeout })
    .then(async (r) => ({
      status: r.status(),
      headers: r.headers(),
      body: (await r.json()) as T,
      latencyMs: Date.now() - started,
    }));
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
