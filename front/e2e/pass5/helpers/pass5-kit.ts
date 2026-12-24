import { expect, type Browser, type BrowserContext, type Page, type Response as PwResponse } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  type CampaignProfile,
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
import { collectVisibleControls, type ObservedControl } from "../../pass3/helpers/pass3-kit.ts";

export {
  type CampaignProfile,
  type HandoffUser,
  type NetworkAuditRecord,
  type ObservedControl,
  type VideoProbeResult,
  collectVisibleControls,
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

export const PASS5_OUT_ROOT =
  process.env.OVPT_PASS5_OUT_ROOT || "/Volumes/Home/MacStudioData/demo/ai-guard/pass5-qualif-e2e";

export type OvptRunMode = "qualif" | "demo";

export function getOvptMode(): OvptRunMode {
  const raw = (process.env.OVPT_MODE || "qualif").trim().toLowerCase();
  if (raw === "demo") {
    if (process.env.OVPT_ALLOW_STAGE2_DEMO !== "1") {
      throw new Error(
        "STAGE 1 BOUNDARY VIOLATION: OVPT_MODE=demo is forbidden during Stage 1 (0 files allowed in user-journeys/).",
      );
    }
    return "demo";
  }
  return "qualif";
}

export interface Pass5Profile extends CampaignProfile {
  authKind: "oidc" | "local";
  recordVideo: boolean;
  localUsername?: string;
  localPassword?: string;
  localViewerUsername?: string;
  localViewerPassword?: string;
}

export function shouldRecordVideoForCampaign(campaign: string): boolean {
  // Standard v5.2 QA-Only Video Policy:
  // dev-cloud & dev-airgap MUST run with video: 'off' (0 .mp4 under dev*).
  // qa-cloud, qa-airgap, local-sqlite, mysql-ha keep 1080p H.264 High 0-subtitle MP4.
  return !campaign.startsWith("dev-");
}

export function loadPass5Profile(): Pass5Profile {
  const campaign = (process.env.OVPT_CAMPAIGN || "dev-cloud").trim();
  if (campaign === "local-sqlite" || campaign === "mysql-ha") {
    const baseUrl = (process.env.OVPT_LOCAL_BASE_URL || "http://127.0.0.1:8789").replace(/\/+$/, "");
    return {
      campaign,
      env: "dev",
      profile: "cloud",
      label: campaign === "local-sqlite" ? "Local SQLite (Store16)" : "MySQL 8.4 HA (Owned + GET_LOCK)",
      namespace: "local",
      aifmNamespace: "local",
      unleashNamespace: "local",
      kubeContext: "dev",
      baseUrl,
      wsProxyUrl: baseUrl,
      ssoUrl: baseUrl,
      aifmUrl: baseUrl,
      caFile: "",
      handoffFile: "",
      outDir: join(PASS5_OUT_ROOT, campaign),
      allowedHostSuffix: ".k8s.home.arpa",
      egressDynamicAllowed: true,
      strictZeroExternalRequests: true,
      expectHaReplicas: campaign === "mysql-ha" ? 2 : 1,
      runPodKillHa: false,
      authKind: "local",
      recordVideo: true,
      localUsername: process.env.OVPT_LOCAL_USER || "admin-entreprise-a",
      localPassword: process.env.OVPT_LOCAL_PASSWORD || "",
      localViewerUsername: process.env.OVPT_LOCAL_VIEWER_USER || "user-entreprise-a",
      localViewerPassword: process.env.OVPT_LOCAL_VIEWER_PASSWORD || "",
    };
  }
  if (campaign && !process.env.OVPT_TARGET_ENV && !process.env.OVPT_TARGET_PROFILE) {
    const [derivedEnv, derivedProfile] = campaign.split("-");
    if ((derivedEnv === "dev" || derivedEnv === "qa") && (derivedProfile === "cloud" || derivedProfile === "airgap")) {
      process.env.OVPT_TARGET_ENV = derivedEnv;
      process.env.OVPT_TARGET_PROFILE = derivedProfile;
    }
  }
  const base = loadActiveProfile();
  return {
    ...base,
    outDir: join(PASS5_OUT_ROOT, base.campaign),
    authKind: "oidc",
    recordVideo: shouldRecordVideoForCampaign(base.campaign),
  };
}

export interface ButtonFiveLayerProof {
  button_id: string;
  view: string;
  control_type: "button" | "tab" | "menu_item" | "modal_action" | "toggle" | "form_submit" | "link" | "filter";
  label: string;
  selector: string;
  layer1_http_and_console: {
    method: string;
    path: string;
    status: number;
    request_id: string | null;
    latency_ms: number;
    console_errors: number;
    page_errors: number;
  };
  layer2_physical_effect: Record<string, unknown>;
  layer3_ui_derived: string;
  layer4_hard_reload_f5: string;
  layer5_session2_and_rbac: string;
  toast_only: false;
  verdict: "PASS" | "FAIL";
  observed_at: string;
}

export interface Pass5VideoProbe extends VideoProbeResult {
  subtitle_streams: number;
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

export function transcodeAndProbePass5Mp4(rawWebmPath: string, outMp4Path: string): Pass5VideoProbe {
  const ffmpeg = findBin("ffmpeg");
  const ffprobe = findBin("ffprobe");

  // Standard v5.2 Voie A Qualif: 1920x1080 H.264 High yuv420p 30fps +faststart,
  // STRICTLY 0 subtitle stream (-sn) and 0 .vtt sidecar!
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
      "-sn",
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
  const streams = parsed.streams ?? [];
  const v = streams.find((s) => s.codec_type === "video") ?? {};
  const a = streams.find((s) => s.codec_type === "audio") ?? {};
  const subtitle_streams = streams.filter((s) => s.codec_type === "subtitle").length;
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
    subtitle_streams === 0 &&
    duration_sec >= 2.0 &&
    size_bytes > 15_000 &&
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
    subtitle_streams,
    duration_sec,
    size_bytes,
    faststart,
    pass,
  };
}

export function assertNoSecretsInText(text: string, secrets: Set<string>, label: string): void {
  for (const s of secrets) {
    if (s && s.length >= 6 && text.includes(s)) {
      throw new Error(`SECURITY VIOLATION: secret leaked into Pass 5 artifact ${label}`);
    }
  }
  if (/Bearer\s+[A-Za-z0-9._-]{20,}/.test(text)) {
    throw new Error(`SECURITY VIOLATION: bearer token pattern leaked into Pass 5 artifact ${label}`);
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
    throw new Error(`SECURITY VIOLATION: private key leaked into Pass 5 artifact ${label}`);
  }
}

export interface Pass5Session {
  profile: Pass5Profile;
  mode: OvptRunMode;
  scenarioSlug: string;
  mp4Path: string | null;
  probesPath: string;
  thumbPath: string;
  context: BrowserContext;
  page: Page;
  secrets: Set<string>;
  buttonProofs: ButtonFiveLayerProof[];
  observedControls: ObservedControl[];
  consoleErrors: string[];
  pageErrors: string[];
  recordButtonProof: (proof: Omit<ButtonFiveLayerProof, "observed_at" | "toast_only">) => void;
  scanDomControls: (viewLabel: string, targetPage?: Page) => Promise<number>;
  pause: (ms?: number) => Promise<void>;
  reAuthAfterReload: (user?: HandoffUser, preferredMode?: "administration" | "personal") => Promise<void>;
  getTrackedResponses: () => { method: string; url: string; status: number; requestId: string | null }[];
  finish: (meta: {
    title: string;
    summary: string;
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => Promise<{ video: Pass5VideoProbe | null; network: NetworkAuditRecord }>;
}

async function loginLocalHuman(
  page: Page,
  profile: Pass5Profile,
  _username: string,
  token: string,
  preferredMode: "administration" | "personal",
): Promise<void> {
  if (!token.trim()) {
    throw new Error("Missing local operator token (OVPT_LOCAL_PASSWORD) for local-sqlite / mysql-ha login");
  }
  await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('[data-testid="login-token-input"], [data-testid="login-local-toggle"]', {
    timeout: 20_000,
  });
  if ((await page.getByTestId("login-token-input").count()) === 0) {
    await page.getByTestId("login-local-toggle").click();
  }
  await expect(page.getByTestId("login-token-input")).toBeVisible({ timeout: 20_000 });
  await page.getByTestId("login-token-input").fill(token);
  await page.getByTestId("login-token-submit").click();
  await page.waitForSelector(
    '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 25_000 },
  );
  const modeBtn = page.getByTestId(`context-enter-${preferredMode}`).first();
  if ((await modeBtn.count()) > 0) {
    await modeBtn.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
}

export async function startPass5Session(
  browser: Browser,
  profile: Pass5Profile,
  opts: {
    scenarioSlug: string;
    username: string;
    preferredMode?: "administration" | "personal";
    preferredTenantMatch?: string;
    visibleLogin?: boolean;
    viewport?: { width: number; height: number };
  },
): Promise<Pass5Session> {
  const mode = getOvptMode();
  const outDir = profile.outDir;
  mkdirSync(outDir, { recursive: true });
  const tmpVideoDir = join(outDir, `.tmp-${opts.scenarioSlug}`);
  if (profile.recordVideo) {
    rmSync(tmpVideoDir, { recursive: true, force: true });
    mkdirSync(tmpVideoDir, { recursive: true });
  }

  const mp4Path = profile.recordVideo ? join(outDir, `${opts.scenarioSlug}.mp4`) : null;
  const probesPath = join(outDir, `${opts.scenarioSlug}.probes.json`);
  const thumbPath = join(outDir, `${opts.scenarioSlug}.png`);

  const secrets = new Set<string>();
  let handoffUser: HandoffUser | null = null;
  if (profile.authKind === "oidc") {
    handoffUser = loadHandoffUser(profile, opts.username);
    secrets.add(handoffUser.password);
  } else if (profile.localPassword) {
    secrets.add(profile.localPassword);
  }

  const vp = opts.viewport ?? { width: 1920, height: 1080 };
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: vp,
    ...(profile.recordVideo ? { recordVideo: { dir: tmpVideoDir, size: vp } } : {}),
  });

  if (profile.authKind === "oidc" && handoffUser && !opts.visibleLogin) {
    const handover = await preAuthenticateOidcStrict(profile, handoffUser);
    await context.addCookies(handover.cookies);
    await context.addInitScript((token: string) => {
      if (
        window.location.pathname === "/auth/oidc/complete" &&
        !window.sessionStorage.getItem("__pass5_initial_redeemed")
      ) {
        window.sessionStorage.setItem("__pass5_initial_redeemed", "1");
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
      transientBusy503.push({ url: u.split("?")[0] ?? u, status });
    } else if (status >= 500) {
      failed5xx.push({ url: u.split("?")[0] ?? u, status });
    }
  });
  page.on("console", (msg) => {
    if (msg.type() !== "error") return;
    const text = msg.text();
    // P2-CONC-01: HumanApiClient transparently retries transient HTTP 503 GateBusy on /api/v1/human/*
    // (tracked separately in transient_busy_503_retried); all other 5xx fail immediately via failed5xx.
    if (text.includes("status of 503") && failed5xx.length === 0) return;
    consoleErrors.push(text);
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  const startedAt = Date.now();
  const buttonProofs: ButtonFiveLayerProof[] = [];
  const observedControls: ObservedControl[] = [];
  const desiredMode = opts.preferredMode ?? "administration";

  if (!opts.visibleLogin) {
    if (profile.authKind === "oidc") {
      await page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
      await page.waitForSelector(
        '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
        { timeout: 30_000 },
      );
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
        if (!clicked && (await page.getByTestId(`context-enter-${desiredMode}`).count()) > 0) {
          await page.getByTestId(`context-enter-${desiredMode}`).first().click();
        }
      } else if ((await page.getByTestId(`context-enter-${desiredMode}`).count()) > 0) {
        await page.getByTestId(`context-enter-${desiredMode}`).first().click();
      } else if ((await page.getByTestId("context-enter-personal").count()) > 0) {
        await page.getByTestId("context-enter-personal").first().click();
      }
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
    } else {
      await loginLocalHuman(
        page,
        profile,
        profile.localUsername || opts.username,
        profile.localPassword || "",
        desiredMode,
      );
    }
    const dismissCount = await page.getByTestId("onboarding-dismiss").count();
    if (dismissCount > 0) {
      await page.getByTestId("onboarding-dismiss").click();
    }
  } else {
    await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  }

  const pause = async (ms = 400) => {
    await page.waitForTimeout(ms);
  };

  const recordButtonProof = (proof: Omit<ButtonFiveLayerProof, "observed_at" | "toast_only">) => {
    buttonProofs.push({
      ...proof,
      toast_only: false,
      observed_at: new Date().toISOString(),
    });
  };

  const scanDomControls = async (viewLabel: string, targetPage = page): Promise<number> => {
    const found = await collectVisibleControls(targetPage, viewLabel);
    observedControls.push(...found);
    return found.length;
  };

  const reAuthAfterReload = async (
    targetUser?: HandoffUser,
    preferredMode: "administration" | "personal" = desiredMode,
  ) => {
    await page.reload({ waitUntil: "domcontentloaded" });
    if (profile.authKind === "local") {
      await loginLocalHuman(
        page,
        profile,
        profile.localUsername || opts.username,
        profile.localPassword || "",
        preferredMode,
      );
      return;
    }
    const userToUse = targetUser ?? handoffUser;
    if (!userToUse) throw new Error("Missing OIDC handoff user for reAuthAfterReload");
    await context.clearCookies();
    const reAuth = await preAuthenticateOidcStrict(profile, userToUse);
    await context.addCookies(reAuth.cookies);
    await page.evaluate((tok: string) => {
      window.sessionStorage.setItem("__pass5_initial_redeemed", "1");
      window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
    }, reAuth.correlationToken);
    await page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector(
      `[data-testid="primary-nav"], [data-testid="context-enter-${preferredMode}"], [data-testid="context-enter-personal"]`,
      { timeout: 30_000 },
    );
    if ((await page.getByTestId(`context-enter-${preferredMode}`).count()) > 0) {
      await page.getByTestId(`context-enter-${preferredMode}`).first().click();
    }
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
    if ((await page.getByTestId("onboarding-dismiss").count()) > 0) {
      await page.getByTestId("onboarding-dismiss").click();
    }
  };

  const finish = async (meta: {
    title: string;
    summary: string;
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => {
    if (profile.recordVideo) {
      const minMs = meta.minDurationMs ?? 3_000;
      const elapsedMs = Date.now() - startedAt;
      if (elapsedMs < minMs) {
        await page.waitForTimeout(minMs - elapsedMs);
      }
    }

    await page.screenshot({ path: thumbPath, fullPage: false });
    const videoObj = profile.recordVideo ? page.video() : null;
    await context.close();

    let video: Pass5VideoProbe | null = null;
    if (profile.recordVideo && mp4Path) {
      let rawWebmPath = videoObj ? await videoObj.path() : "";
      if (!rawWebmPath || !existsSync(rawWebmPath)) {
        const files = readdirSync(tmpVideoDir).filter((f) => f.endsWith(".webm"));
        if (files[0]) rawWebmPath = join(tmpVideoDir, files[0]);
      }
      if (!rawWebmPath || !existsSync(rawWebmPath)) {
        throw new Error(`No recorded WebM found in ${tmpVideoDir}`);
      }
      video = transcodeAndProbePass5Mp4(rawWebmPath, mp4Path);
      rmSync(tmpVideoDir, { recursive: true, force: true });
      expect(video.pass, `ffprobe Pass 5 check failed for ${mp4Path}: ${JSON.stringify(video)}`).toBe(true);
      expect(video.subtitle_streams, `Voie A Qualif MUST have 0 subtitle streams: ${mp4Path}`).toBe(0);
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
        consoleErrors.length === 0 &&
        pageErrors.length === 0,
    };

    const receiptObj = {
      schema: "ovpt.pass5.stage1.qualif-probes.v5.2",
      mode,
      campaign: profile.campaign,
      env: profile.env,
      profile: profile.profile,
      scenario: opts.scenarioSlug,
      title: meta.title,
      summary: meta.summary,
      target_url: profile.baseUrl,
      video_policy: profile.recordVideo ? "qa_or_local_0_subtitles" : "dev_video_off",
      mp4_relative: mp4Path ? `${profile.campaign}/${opts.scenarioSlug}.mp4` : null,
      thumb_relative: `${profile.campaign}/${opts.scenarioSlug}.png`,
      observed_dom_controls: observedControls,
      button_proofs: buttonProofs,
      toast_only_assertions: 0,
      video,
      network,
      extra_evidence: {
        ...(meta.extraEvidence ?? {}),
        transient_busy_503_retried: transientBusy503.length,
      },
      verdict:
        buttonProofs.some((p) => p.verdict === "FAIL") ||
        (video !== null && !video.pass) ||
        !network.pass
          ? "FAIL"
          : "PASS",
      recorded_at: new Date().toISOString(),
    };
    const serialized = JSON.stringify(receiptObj, null, 2);
    assertNoSecretsInText(serialized, secrets, probesPath);
    writeFileSync(probesPath, `${serialized}\n`, "utf8");

    if (profile.strictZeroExternalRequests) {
      expect(
        externalRequests,
        `Airgap violation — external requests detected: ${JSON.stringify(externalRequests)}`,
      ).toHaveLength(0);
    }
    expect(failed5xx, `Unexpected HTTP 5xx detected: ${JSON.stringify(failed5xx)}`).toHaveLength(0);
    expect(consoleErrors, `Unexpected console errors: ${JSON.stringify(consoleErrors)}`).toHaveLength(0);
    expect(pageErrors, `Uncaught page errors: ${JSON.stringify(pageErrors)}`).toHaveLength(0);

    return { video, network };
  };

  return {
    profile,
    mode,
    scenarioSlug: opts.scenarioSlug,
    mp4Path,
    probesPath,
    thumbPath,
    context,
    page,
    secrets,
    buttonProofs,
    observedControls,
    consoleErrors,
    pageErrors,
    recordButtonProof,
    scanDomControls,
    pause,
    reAuthAfterReload,
    getTrackedResponses: () => trackedResponses,
    finish,
  };
}
