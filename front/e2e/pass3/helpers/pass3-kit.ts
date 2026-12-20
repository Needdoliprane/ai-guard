import { expect, type Browser, type BrowserContext, type Page, type Response as PwResponse } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  type CampaignProfile,
  type FiveLayerProbe,
  type HandoffUser,
  type NetworkAuditRecord,
  type VideoProbeResult,
  installOvptCursorOverlay,
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  preAuthenticateOidcStrict,
  probeCld039PreAuthBurst,
  probeKeycloakCld059,
  probeVictoriaLogsByRequestId,
  runAifmToAiGuardRedThread,
  runHomelabKubectl,
  strictHttpsRequest,
  testOidcLogoutStrict,
  waitForJsonResponse,
} from "../../m131/helpers/campaign-kit.ts";

export {
  type CampaignProfile,
  type FiveLayerProbe,
  type HandoffUser,
  type NetworkAuditRecord,
  type VideoProbeResult,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  preAuthenticateOidcStrict,
  probeCld039PreAuthBurst,
  probeKeycloakCld059,
  probeVictoriaLogsByRequestId,
  runAifmToAiGuardRedThread,
  runHomelabKubectl,
  strictHttpsRequest,
  testOidcLogoutStrict,
  waitForJsonResponse,
};

export const PASS3_ROOT =
  process.env.OVPT_PASS3_OUT_ROOT || "/Volumes/Home/MacStudioData/demo/ai-guard/pass3-exhaustive";

export interface ObservedControl {
  tag: string;
  role: string | null;
  testId: string | null;
  ariaLabel: string | null;
  text: string;
  view: string;
}

export interface AtomicClipSession {
  profile: CampaignProfile;
  viewSlug: string;
  actionSlug: string;
  mp4Path: string;
  receiptPath: string;
  thumbPath: string;
  context: BrowserContext;
  page: Page;
  probes: FiveLayerProbe[];
  secrets: Set<string>;
  observedControls: ObservedControl[];
  recordProbe: (probe: Omit<FiveLayerProbe, "observed_at">) => void;
  scanDomControls: (viewLabel: string, targetPage?: Page) => Promise<number>;
  pause: (ms?: number) => Promise<void>;
  reAuthAfterReload: (user: HandoffUser, preferredMode?: "administration" | "personal") => Promise<void>;
  getTrackedResponses: () => { method: string; url: string; status: number; requestId: string | null }[];
  finish: (meta: {
    title: string;
    summary: string;
    controlsCovered: string[];
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => Promise<{ video: VideoProbeResult; network: NetworkAuditRecord }>;
}

export function loadPass3Profile(): CampaignProfile {
  const base = loadActiveProfile();
  return {
    ...base,
    outDir: join(PASS3_ROOT, base.campaign),
  };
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

export function transcodeAndProbeAtomicMp4(rawWebmPath: string, outMp4Path: string): VideoProbeResult {
  const ffmpeg = findBin("ffmpeg");
  const ffprobe = findBin("ffprobe");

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
      "20",
      "-preset",
      "fast",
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
    duration_sec >= 3.5 &&
    size_bytes > 20_000 &&
    faststart;

  return {
    file: outMp4Path,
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
      throw new Error(`SECURITY VIOLATION: secret leaked into Pass 3 artifact ${label}`);
    }
  }
  if (/Bearer\s+[A-Za-z0-9._-]{20,}/.test(text)) {
    throw new Error(`SECURITY VIOLATION: bearer token pattern leaked into Pass 3 artifact ${label}`);
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
    throw new Error(`SECURITY VIOLATION: private key leaked into Pass 3 artifact ${label}`);
  }
}

export async function collectVisibleControls(page: Page, viewLabel: string): Promise<ObservedControl[]> {
  return page.evaluate((view: string) => {
    const sel =
      'button, a[href], input, select, textarea, summary, [role="tab"], [role="menuitem"], [role="switch"], [role="checkbox"], [role="combobox"]';
    const nodes = Array.from(document.querySelectorAll<HTMLElement>(sel));
    const seen = new Set<string>();
    const out: {
      tag: string;
      role: string | null;
      testId: string | null;
      ariaLabel: string | null;
      text: string;
      view: string;
    }[] = [];
    for (const el of nodes) {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) continue;
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden") continue;
      const testId = el.getAttribute("data-testid");
      const role = el.getAttribute("role");
      const ariaLabel = el.getAttribute("aria-label");
      const text = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80);
      const tag = el.tagName.toLowerCase();
      const key = `${tag}|${role ?? ""}|${testId ?? ""}|${ariaLabel ?? ""}|${text}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ tag, role, testId, ariaLabel, text, view });
    }
    return out;
  }, viewLabel);
}

export async function startAtomicClip(
  browser: Browser,
  profile: CampaignProfile,
  opts: {
    viewSlug: string;
    actionSlug: string;
    username: string;
    preferredMode?: "administration" | "personal";
    preferredTenantMatch?: string;
    visibleLogin?: boolean;
    viewport?: { width: number; height: number };
  },
): Promise<AtomicClipSession> {
  const viewDir = join(profile.outDir, opts.viewSlug);
  const tmpVideoDir = join(viewDir, `.tmp-${opts.actionSlug}`);
  mkdirSync(viewDir, { recursive: true });
  rmSync(tmpVideoDir, { recursive: true, force: true });
  mkdirSync(tmpVideoDir, { recursive: true });

  const mp4Path = join(viewDir, `${opts.actionSlug}.mp4`);
  const receiptPath = join(viewDir, `${opts.actionSlug}.json`);
  const thumbPath = join(viewDir, `${opts.actionSlug}.png`);

  const user = loadHandoffUser(profile, opts.username);
  const secrets = new Set<string>([user.password]);
  const vp = opts.viewport ?? { width: 1920, height: 1080 };

  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: vp,
    recordVideo: { dir: tmpVideoDir, size: vp },
  });

  if (!opts.visibleLogin) {
    const handover = await preAuthenticateOidcStrict(profile, user);
    await context.addCookies(handover.cookies);
    await context.addInitScript((token: string) => {
      if (
        window.location.pathname === "/auth/oidc/complete" &&
        !window.sessionStorage.getItem("__pass3_initial_redeemed")
      ) {
        window.sessionStorage.setItem("__pass3_initial_redeemed", "1");
        window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
      }
    }, handover.correlationToken);
  }

  const page = await context.newPage();
  await installOvptCursorOverlay(page);

  const uniqueHosts = new Set<string>();
  const externalRequests: NetworkAuditRecord["external_requests"] = [];
  const failed5xx: NetworkAuditRecord["failed_5xx"] = [];
  const transientBusy503: { url: string; status: number }[] = [];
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
      const isInternal = host.endsWith(profile.allowedHostSuffix) || host === "127.0.0.1" || host === "localhost";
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
    if (status === 503 && u.includes("/api/v1/human/")) {
      // P2-CONC-01: transient 503 identity_unavailable under peer OIDC write-epoch contention
      // is expected to be auto-retried by HumanApiClient; track separately from hard 5xx errors.
      transientBusy503.push({ url: u.split("?")[0] ?? u, status });
    } else if (status >= 500) {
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
  const observedControls: ObservedControl[] = [];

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
    if (await dismiss.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await dismiss.click();
    }
  } else {
    await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  }

  const pause = async (ms = 600) => {
    await page.waitForTimeout(ms);
  };

  const recordProbe = (probe: Omit<FiveLayerProbe, "observed_at">) => {
    probes.push({ ...probe, observed_at: new Date().toISOString() });
  };

  const scanDomControls = async (viewLabel: string, targetPage = page): Promise<number> => {
    const found = await collectVisibleControls(targetPage, viewLabel);
    observedControls.push(...found);
    return found.length;
  };

  const reAuthAfterReload = async (
    targetUser: HandoffUser,
    preferredMode: "administration" | "personal" = "administration",
  ) => {
    await page.reload({ waitUntil: "domcontentloaded" });
    await context.clearCookies();
    const reAuth = await preAuthenticateOidcStrict(profile, targetUser);
    await context.addCookies(reAuth.cookies);
    await page.evaluate((tok: string) => {
      window.sessionStorage.setItem("__pass3_initial_redeemed", "1");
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
    if (await dismiss.isVisible({ timeout: 800 }).catch(() => false)) {
      await dismiss.click();
    }
  };

  const finish = async (meta: {
    title: string;
    summary: string;
    controlsCovered: string[];
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => {
    const minMs = meta.minDurationMs ?? 5_000;
    const elapsedMs = Date.now() - startedAt;
    if (elapsedMs < minMs) {
      await page.waitForTimeout(minMs - elapsedMs);
    }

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

    const video = transcodeAndProbeAtomicMp4(rawWebmPath, mp4Path);
    rmSync(tmpVideoDir, { recursive: true, force: true });

    const network: NetworkAuditRecord = {
      campaign: profile.campaign,
      scenario: `${opts.viewSlug}/${opts.actionSlug}`,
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

    const receiptObj = {
      schema: "ovpt.m159.pass3.atomic-clip.v1",
      campaign: profile.campaign,
      env: profile.env,
      profile: profile.profile,
      view: opts.viewSlug,
      action: opts.actionSlug,
      title: meta.title,
      summary: meta.summary,
      target_url: profile.baseUrl,
      mp4_relative: `${profile.campaign}/${opts.viewSlug}/${opts.actionSlug}.mp4`,
      thumb_relative: `${profile.campaign}/${opts.viewSlug}/${opts.actionSlug}.png`,
      controls_covered: meta.controlsCovered,
      observed_dom_controls: observedControls,
      video,
      network,
      probes,
      extra_evidence: { ...(meta.extraEvidence ?? {}), transient_busy_503_retried: transientBusy503.length },
      verdict:
        probes.some((p) => p.verdict === "FAIL") || !video.pass || !network.pass ? "FAIL" : "PASS",
      recorded_at: new Date().toISOString(),
    };
    const serialized = JSON.stringify(receiptObj, null, 2);
    assertNoSecretsInText(serialized, secrets, receiptPath);
    writeFileSync(receiptPath, `${serialized}\n`, "utf8");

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
    viewSlug: opts.viewSlug,
    actionSlug: opts.actionSlug,
    mp4Path,
    receiptPath,
    thumbPath,
    context,
    page,
    probes,
    secrets,
    observedControls,
    recordProbe,
    scanDomControls,
    pause,
    reAuthAfterReload,
    getTrackedResponses: () => trackedResponses,
    finish,
  };
}
