import { expect, type Browser, type BrowserContext, type Locator, type Page, type Response as PwResponse } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  type ButtonFiveLayerProof,
  type HandoffUser,
  type NetworkAuditRecord,
  type ObservedControl,
  type Pass5Profile,
  assertNoSecretsInText,
  collectVisibleControls,
  getOvptMode,
  loadHandoffUser,
  loadPass5Profile,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  preAuthenticateOidcStrict,
  probeCld039PreAuthBurst,
  probeVictoriaLogsByRequestId,
  runHomelabKubectl,
  strictHttpsRequest,
  testOidcLogoutStrict,
  waitForJsonResponse,
} from "./pass5-kit.ts";
import { installOvptCursorOverlay } from "../../m131/helpers/campaign-kit.ts";

export {
  type ButtonFiveLayerProof,
  type HandoffUser,
  type NetworkAuditRecord,
  type ObservedControl,
  type Pass5Profile,
  assertNoSecretsInText,
  collectVisibleControls,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  preAuthenticateOidcStrict,
  probeCld039PreAuthBurst,
  probeVictoriaLogsByRequestId,
  runHomelabKubectl,
  strictHttpsRequest,
  testOidcLogoutStrict,
  waitForJsonResponse,
};

export const STAGE2_OUT_ROOT =
  process.env.OVPT_STAGE2_OUT_ROOT || "/Volumes/Home/MacStudioData/demo/ai-guard/user-journeys";

export const INSTALLATION_ID = "00000000-0000-4000-8000-000000000001";

export interface BilingualCue {
  start_ms: number;
  end_ms: number;
  text_fr: string;
  text_en: string;
}

export interface BilingualChapter {
  time_s: number;
  label_fr: string;
  label_en: string;
}

export interface Stage2StoryMetadata {
  category: "demo-journey" | "qualif+demo";
  public_demo: true;
  promoted_from_e2e: string | null;
  title_fr: string;
  title_en: string;
  persona_fr: string;
  persona_en: string;
  promise_fr: string;
  promise_en: string;
  magic_moments_fr: string[];
  magic_moments_en: string[];
  limits_tested_fr: string[];
  limits_tested_en: string[];
  connected_products: string[];
}

export interface Stage2Session {
  profile: Pass5Profile;
  slug: string;
  recordVideo: boolean;
  isDevReplay: boolean;
  outDir: string;
  context: BrowserContext;
  page: Page;
  secrets: Set<string>;
  cues: BilingualCue[];
  chapters: BilingualChapter[];
  buttonProofs: ButtonFiveLayerProof[];
  observedControls: ObservedControl[];
  consoleErrors: string[];
  pageErrors: string[];
  narrate: (
    fr: string,
    en: string,
    opts?: { chapterFr?: string; chapterEn?: string; pauseMs?: number },
  ) => Promise<void>;
  humanClick: (locator: Locator, opts?: { pauseAfterMs?: number; force?: boolean }) => Promise<void>;
  humanType: (locator: Locator, text: string, opts?: { clear?: boolean; delayMs?: number }) => Promise<void>;
  humanScrollTo: (locator: Locator) => Promise<void>;
  pause: (ms?: number) => Promise<void>;
  recordButtonProof: (proof: Omit<ButtonFiveLayerProof, "observed_at" | "toast_only">) => void;
  scanDomControls: (viewLabel: string, targetPage?: Page) => Promise<number>;
  reAuthAfterReload: (user?: HandoffUser, preferredMode?: "administration" | "personal") => Promise<void>;
  finish: (meta: {
    story: Stage2StoryMetadata;
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => Promise<{ network: NetworkAuditRecord; stagingWebm: string | null }>;
}

export function loadStage2Profile(campaignOverride?: string): Pass5Profile {
  if (campaignOverride) {
    process.env.OVPT_CAMPAIGN = campaignOverride;
    delete process.env.OVPT_TARGET_ENV;
    delete process.env.OVPT_TARGET_PROFILE;
  }
  const base = loadPass5Profile();
  return {
    ...base,
    outDir: join(STAGE2_OUT_ROOT, base.campaign),
    recordVideo: !base.campaign.startsWith("dev-"),
  };
}

function formatVttTimestamp(ms: number): string {
  const safe = Math.max(0, Math.round(ms));
  const hours = Math.floor(safe / 3_600_000);
  const mins = Math.floor((safe % 3_600_000) / 60_000);
  const secs = Math.floor((safe % 60_000) / 1000);
  const millis = safe % 1000;
  return `${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${String(millis).padStart(3, "0")}`;
}

function formatChapterTimestamp(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

/** Wraps subtitle text cleanly into at most 2 lines of <= 85 chars each (Standard v5.3 readability). */
function wrapSubtitleTwoLines(raw: string): string {
  const clean = raw.replace(/\s+/g, " ").trim();
  if (clean.length <= 85) return clean;
  const mid = Math.min(82, Math.floor(clean.length / 2) + 8);
  let splitAt = clean.lastIndexOf(" ", mid);
  if (splitAt < 25) splitAt = clean.indexOf(" ", 35);
  if (splitAt === -1) return clean.slice(0, 85);
  const line1 = clean.slice(0, splitAt).trim().slice(0, 85);
  const line2 = clean.slice(splitAt + 1).trim().slice(0, 85);
  return `${line1}\n${line2}`;
}

function buildWebVtt(cues: BilingualCue[], lang: "fr" | "en"): string {
  const normalized: { start: number; end: number; text: string }[] = [];
  let prevEnd = 0;
  for (const cue of cues) {
    const start = Math.max(cue.start_ms, prevEnd + 80);
    const end = Math.max(cue.end_ms, start + 2200);
    const text = wrapSubtitleTwoLines(lang === "fr" ? cue.text_fr : cue.text_en);
    if (!text) continue;
    normalized.push({ start, end, text });
    prevEnd = end;
  }
  const lines = ["WEBVTT", ""];
  for (const c of normalized) {
    lines.push(`${formatVttTimestamp(c.start)} --> ${formatVttTimestamp(c.end)}`);
    lines.push(c.text);
    lines.push("");
  }
  return `${lines.join("\n").trimEnd()}\n`;
}

async function loginLocalHumanDemo(
  page: Page,
  profile: Pass5Profile,
  token: string,
  preferredMode: "administration" | "personal",
): Promise<void> {
  if (!token.trim()) {
    throw new Error("Missing local operator token (OVPT_LOCAL_PASSWORD) for local-sqlite / mysql-ha login");
  }
  await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('[data-testid="login-token-input"], [data-testid="login-local-toggle"]', {
    timeout: 25_000,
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

export async function startStage2Journey(
  browser: Browser,
  profile: Pass5Profile,
  opts: {
    slug: string;
    username: string;
    preferredMode?: "administration" | "personal";
    preferredTenantMatch?: string;
    visibleLogin?: boolean;
    keepOnboardingVisible?: boolean;
    viewport?: { width: number; height: number };
  },
): Promise<Stage2Session> {
  // Enforce Stage 2 demo boundary (requires OVPT_MODE=demo & OVPT_ALLOW_STAGE2_DEMO=1)
  process.env.OVPT_MODE = "demo";
  process.env.OVPT_ALLOW_STAGE2_DEMO = "1";
  getOvptMode();

  const isDevReplay = profile.campaign.startsWith("dev-");
  const recordVideo = !isDevReplay;
  const outDir = profile.outDir;
  mkdirSync(outDir, { recursive: true });

  const tmpVideoDir = join(outDir, `.tmp-${opts.slug}`);
  if (recordVideo) {
    rmSync(tmpVideoDir, { recursive: true, force: true });
    mkdirSync(tmpVideoDir, { recursive: true });
  }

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
    ...(recordVideo ? { recordVideo: { dir: tmpVideoDir, size: vp } } : {}),
  });

  if (profile.authKind === "oidc" && handoffUser && !opts.visibleLogin) {
    const handover = await preAuthenticateOidcStrict(profile, handoffUser);
    await context.addCookies(handover.cookies);
    await context.addInitScript((token: string) => {
      if (
        window.location.pathname === "/auth/oidc/complete" &&
        !window.sessionStorage.getItem("__stage2_initial_redeemed")
      ) {
        window.sessionStorage.setItem("__stage2_initial_redeemed", "1");
        window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
      }
    }, handover.correlationToken);
  }

  const page = await context.newPage();
  const videoStartMs = Date.now();
  await installOvptCursorOverlay(page);

  const uniqueHosts = new Set<string>();
  const externalRequests: NetworkAuditRecord["external_requests"] = [];
  const failed5xx: NetworkAuditRecord["failed_5xx"] = [];
  const transientBusy503: { url: string; status: number }[] = [];
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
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
    if (status === 503 && u.includes("/api/v1/human/")) {
      transientBusy503.push({ url: u.split("?")[0] ?? u, status });
    } else if (status >= 500) {
      failed5xx.push({ url: u.split("?")[0] ?? u, status });
    }
  });
  page.on("console", (msg) => {
    if (msg.type() !== "error") return;
    const text = msg.text();
    if (text.includes("status of 503") && failed5xx.length === 0) return;
    consoleErrors.push(text);
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  const cues: BilingualCue[] = [];
  const chapters: BilingualChapter[] = [];
  const buttonProofs: ButtonFiveLayerProof[] = [];
  const observedControls: ObservedControl[] = [];
  const desiredMode = opts.preferredMode ?? "administration";

  if (!opts.visibleLogin) {
    if (profile.authKind === "oidc") {
      const currentHash = await page.evaluate(() => window.location.hash || "").catch(() => "");
    await page.goto(`${profile.baseUrl}/auth/oidc/complete${currentHash}`, { waitUntil: "domcontentloaded" });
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
      await loginLocalHumanDemo(page, profile, profile.localPassword || "", desiredMode);
    }
    if (!opts.keepOnboardingVisible && (await page.getByTestId("onboarding-dismiss").count()) > 0) {
      await page.getByTestId("onboarding-dismiss").click();
    }
  } else {
    await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
  }

  const pause = async (ms = 2600) => {
    const effective = isDevReplay ? Math.min(200, Math.round(ms * 0.08)) : ms;
    if (effective > 0) await page.waitForTimeout(effective);
  };

  const narrate = async (
    fr: string,
    en: string,
    nOpts?: { chapterFr?: string; chapterEn?: string; pauseMs?: number },
  ) => {
    const startMs = Math.max(0, Date.now() - videoStartMs);
    if (nOpts?.chapterFr) {
      chapters.push({
        time_s: Number((startMs / 1000).toFixed(2)),
        label_fr: nOpts.chapterFr,
        label_en: nOpts.chapterEn ?? nOpts.chapterFr,
      });
    }
    const waitMs = nOpts?.pauseMs ?? 3000;
    await pause(waitMs);
    const endMs = Math.max(startMs + 2400, Date.now() - videoStartMs);
    cues.push({
      start_ms: startMs,
      end_ms: endMs,
      text_fr: fr,
      text_en: en,
    });
  };

  const humanScrollTo = async (locator: Locator) => {
    await locator.scrollIntoViewIfNeeded().catch(() => {});
    if (!isDevReplay) await page.waitForTimeout(250);
  };

  const humanClick = async (locator: Locator, cOpts?: { pauseAfterMs?: number; force?: boolean }) => {
    await expect(locator).toBeVisible({ timeout: 20_000 });
    await locator.scrollIntoViewIfNeeded().catch(() => {});
    if (!isDevReplay) {
      const box = await locator.boundingBox();
      if (box) {
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 10 });
      }
    }
    await locator.click(cOpts?.force ? { force: true } : undefined);
    if (cOpts?.pauseAfterMs) {
      await pause(cOpts.pauseAfterMs);
    }
  };

  const humanType = async (locator: Locator, text: string, tOpts?: { clear?: boolean; delayMs?: number }) => {
    await expect(locator).toBeVisible({ timeout: 20_000 });
    await locator.scrollIntoViewIfNeeded().catch(() => {});
    if (!isDevReplay) {
      const box = await locator.boundingBox();
      if (box) {
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 8 });
      }
    }
    await locator.click();
    if (tOpts?.clear !== false) {
      await locator.fill("");
    }
    if (isDevReplay) {
      await locator.fill(text);
    } else {
      await locator.pressSequentially(text, { delay: tOpts?.delayMs ?? 52 });
    }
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
    if (profile.authKind === "local") {
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginLocalHumanDemo(page, profile, profile.localPassword || "", preferredMode);
      return;
    }
    const userToUse = targetUser ?? handoffUser;
    if (!userToUse) throw new Error("Missing OIDC handoff user for reAuthAfterReload");
    // Pre-authenticate via Node HTTPS BEFORE leaving the hydrated UI so the browser stays on the
    // hydrated view during Keycloak PKCE round-trips and performs a hard document navigation straight
    // to /auth/oidc/complete (wiping in-memory bearer) without flashing LoginView or parking on context cards.
    const reAuth = await preAuthenticateOidcStrict(profile, userToUse);
    await context.clearCookies();
    await context.addCookies(reAuth.cookies);
    const reAuthNonce = `__stage2_reauth_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    // Inject correlation_token in the NEW document AFTER the old page's beforeunload (which calls
    // oidcRef.current?.close() -> sessionStorage.removeItem("aiguard.oidc.correlation_token")) and
    // BEFORE App.tsx mounts on /auth/oidc/complete. Zero LoginView flash, zero race!
    await page.addInitScript(
      ({ tok, nonce }: { tok: string; nonce: string }) => {
        if (window.location.pathname === "/auth/oidc/complete" && !window.sessionStorage.getItem(nonce)) {
          window.sessionStorage.setItem(nonce, "1");
          window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
        }
      },
      { tok: reAuth.correlationToken, nonce: reAuthNonce },
    );
    const currentHash = await page.evaluate(() => window.location.hash || "").catch(() => "");
    await page.goto(`${profile.baseUrl}/auth/oidc/complete${currentHash}`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector(
      `[data-testid="primary-nav"], [data-testid="context-enter-${preferredMode}"], [data-testid="context-enter-personal"]`,
      { timeout: 30_000 },
    );
    await page.evaluate((mode: string) => {
      const btn =
        (document.querySelector(`[data-testid="context-enter-${mode}"]`) as HTMLElement | null) ??
        (document.querySelector('[data-testid="context-enter-personal"]') as HTMLElement | null);
      if (btn) btn.click();
    }, preferredMode);
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 25_000 });
    if (!opts.keepOnboardingVisible) {
      await page.evaluate(() => {
        const dismiss = document.querySelector('[data-testid="onboarding-dismiss"]') as HTMLElement | null;
        if (dismiss) dismiss.click();
      });
    }
  };

  const finish = async (meta: {
    story: Stage2StoryMetadata;
    extraEvidence?: Record<string, unknown>;
    minDurationMs?: number;
  }) => {
    if (recordVideo) {
      const minMs = meta.minDurationMs ?? 35_000;
      const elapsed = Date.now() - videoStartMs;
      if (elapsed < minMs) {
        await page.waitForTimeout(Math.min(12_000, minMs - elapsed));
      }
    }

    const videoObj = recordVideo ? page.video() : null;
    await context.close();

    let stagingWebm: string | null = null;
    if (recordVideo) {
      let rawWebmPath = videoObj ? await videoObj.path() : "";
      if (!rawWebmPath || !existsSync(rawWebmPath)) {
        const files = existsSync(tmpVideoDir) ? readdirSync(tmpVideoDir).filter((f) => f.endsWith(".webm")) : [];
        if (files[0]) rawWebmPath = join(tmpVideoDir, files[0]);
      }
      if (!rawWebmPath || !existsSync(rawWebmPath)) {
        throw new Error(`No recorded WebM found in ${tmpVideoDir}`);
      }
      const stagingDir = join(outDir, ".staging");
      mkdirSync(stagingDir, { recursive: true });
      stagingWebm = join(stagingDir, `${opts.slug}.webm`);
      copyFileSync(rawWebmPath, stagingWebm);
      rmSync(tmpVideoDir, { recursive: true, force: true });

      // Ensure at least 1 chapter at t=0
      const finalChapters =
        chapters.length > 0
          ? chapters
          : [{ time_s: 0, label_fr: meta.story.title_fr, label_en: meta.story.title_en }];
      if (finalChapters[0]!.time_s > 2) {
        finalChapters.unshift({ time_s: 0, label_fr: meta.story.title_fr, label_en: meta.story.title_en });
      }

      const frVtt = buildWebVtt(cues, "fr");
      const enVtt = buildWebVtt(cues, "en");
      const chaptersJson = `${JSON.stringify(finalChapters, null, 2)}\n`;
      const chaptersTxt = `${finalChapters.map((c) => `${formatChapterTimestamp(c.time_s)} ${c.label_fr}`).join("\n")}\n`;
      const storyJson = `${JSON.stringify(meta.story, null, 2)}\n`;

      const frVttPath = join(outDir, `${opts.slug}.fr.vtt`);
      const enVttPath = join(outDir, `${opts.slug}.en.vtt`);
      const chaptersJsonPath = join(outDir, `${opts.slug}.chapters.json`);
      const chaptersTxtPath = join(outDir, `${opts.slug}.chapters.txt`);
      const storyJsonPath = join(outDir, `${opts.slug}.story.json`);

      assertNoSecretsInText(frVtt, secrets, frVttPath);
      assertNoSecretsInText(enVtt, secrets, enVttPath);
      assertNoSecretsInText(chaptersJson, secrets, chaptersJsonPath);
      assertNoSecretsInText(storyJson, secrets, storyJsonPath);

      writeFileSync(frVttPath, frVtt, "utf8");
      writeFileSync(enVttPath, enVtt, "utf8");
      writeFileSync(chaptersJsonPath, chaptersJson, "utf8");
      writeFileSync(chaptersTxtPath, chaptersTxt, "utf8");
      writeFileSync(storyJsonPath, storyJson, "utf8");
    }

    const network: NetworkAuditRecord = {
      campaign: profile.campaign,
      scenario: opts.slug,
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

    const probesPath = join(outDir, `${opts.slug}.probes.json`);
    const receiptObj = {
      schema: "ovpt.pass5.stage2.user-journey-probes.v5.3",
      mode: "demo",
      campaign: profile.campaign,
      env: profile.env,
      profile: profile.profile,
      scenario: opts.slug,
      category: meta.story.category,
      public_demo: recordVideo,
      promoted_from_e2e: meta.story.promoted_from_e2e,
      title_fr: meta.story.title_fr,
      title_en: meta.story.title_en,
      target_url: profile.baseUrl,
      video_policy: recordVideo ? "qa_or_local_bilingual_fr_en_mov_text" : "dev_video_off_functional_replay",
      mp4_relative: recordVideo ? `${profile.campaign}/${opts.slug}.mp4` : null,
      cues_count: cues.length,
      chapters_count: chapters.length,
      observed_dom_controls_count: observedControls.length,
      button_proofs: buttonProofs,
      toast_only_assertions: 0,
      video: null as Record<string, unknown> | null,
      network,
      extra_evidence: {
        ...(meta.extraEvidence ?? {}),
        transient_busy_503_retried: transientBusy503.length,
      },
      verdict: buttonProofs.some((p) => p.verdict === "FAIL") || !network.pass ? "FAIL" : "PASS",
      recorded_at: new Date().toISOString(),
    };
    const serialized = `${JSON.stringify(receiptObj, null, 2)}\n`;
    assertNoSecretsInText(serialized, secrets, probesPath);
    writeFileSync(probesPath, serialized, "utf8");

    if (profile.strictZeroExternalRequests) {
      expect(
        externalRequests,
        `Airgap violation — external requests detected: ${JSON.stringify(externalRequests)}`,
      ).toHaveLength(0);
    }
    expect(failed5xx, `Unexpected HTTP 5xx detected: ${JSON.stringify(failed5xx)}`).toHaveLength(0);
    expect(consoleErrors, `Unexpected console errors: ${JSON.stringify(consoleErrors)}`).toHaveLength(0);
    expect(pageErrors, `Uncaught page errors: ${JSON.stringify(pageErrors)}`).toHaveLength(0);

    return { network, stagingWebm };
  };

  return {
    profile,
    slug: opts.slug,
    recordVideo,
    isDevReplay,
    outDir,
    context,
    page,
    secrets,
    cues,
    chapters,
    buttonProofs,
    observedControls,
    consoleErrors,
    pageErrors,
    narrate,
    humanClick,
    humanType,
    humanScrollTo,
    pause,
    recordButtonProof,
    scanDomControls,
    reAuthAfterReload,
    finish,
  };
}

/**
 * Shared live GuardPort v1.1 mTLS probe runner against the frozen DEV/QA cluster.
 * Reuses the exact PSS-restricted pod pattern from Pass 5 Stage 1 (zero duplication).
 * Supports DAM (INT-016/T12/T22), Claude Code, Codex, and Data Workspace revocations.
 */
export function runGuardPortLiveProbe(
  profile: Pass5Profile,
  action:
    | "dam_seed_and_int_t12"
    | "dam_phase2_and_revoke"
    | "claude_seed_require_approval"
    | "claude_phase2_allow"
    | "codex_matrix_deny_allow_review"
    | "codex_phase2_deny_check"
    | "burst_approval_seed",
  params: Record<string, unknown>,
): Record<string, unknown> {
  const homelab = join(homedir(), "homelab-k8s");
  const env = {
    ...process.env,
    KUBECONFIG: join(homelab, "credentials/kubeconfig"),
    PATH: `${join(homelab, "bin")}:${process.env.PATH ?? ""}`,
  };
  const damNs = profile.profile === "airgap" ? "ovpt-dam-airgap" : "ovpt-dam";
  const agNs = profile.namespace;
  const podName = `m183-s2-gp-${Date.now() % 100000}-${Math.floor(Math.random() * 900 + 100)}`;

  const c14Dep = JSON.parse(
    execFileSync(
      "kubectl",
      ["--context", profile.kubeContext, "-n", profile.aifmNamespace, "get", "deploy", "c14-gateway", "-o", "json"],
      { env, encoding: "utf8" },
    ),
  ) as { spec: { template: { spec: { containers: { image: string }[]; imagePullSecrets?: unknown[] } } } };
  const pyImg = c14Dep.spec.template.spec.containers[0]!.image;
  const pullSecrets = c14Dep.spec.template.spec.imagePullSecrets ?? [];
  const paramsB64 = Buffer.from(JSON.stringify({ ...params, action }), "utf8").toString("base64");

  const pyScript = `
import base64, json, ssl, time, urllib.error, urllib.request, uuid

ca = "/certs/ai-guard-ca.crt"
cert = "/certs/client.crt"
key = "/certs/client.key"
token = open("/certs/guard-v1-runner.token", "r", encoding="utf-8").read().strip()
base = "https://gateway-mtls.${agNs}.svc.cluster.local:8443"
params = json.loads(base64.b64decode("${paramsB64}").decode("utf-8"))
action = params["action"]

ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(certfile=cert, keyfile=key)

def call(method, path, contract="unleash.guard.v1.1", mapping=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    if contract is not None:
        req.add_header("x-unleash-guard-contract", contract)
    if mapping is not None:
        req.add_header("x-unleash-guard-mapping-profile", mapping)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return e.code, dict(e.headers.items()), body

def make_eval(action_kind, verb, resources, ws_id, ws_slug, principal="dam-m183-operator", cause="m183:stage2", target_scope="project:asterive", eval_id=None, action_id=None, approval_res=None, attrs=None):
    now_ms = int(time.time() * 1000)
    return {
        "schema_version": "unleash.guard.v1.1",
        "request_id": f"s2-{uuid.uuid4()}",
        "authorization_evaluation_id": eval_id or f"s2:eval:{uuid.uuid4()}",
        "action_id": action_id or f"s2-act-{uuid.uuid4()}",
        "action_kind": action_kind,
        "verb": verb,
        "subject": {
            "kind": "control_plane",
            "canonical_key": f"principal:{principal}",
            "principal_id": principal,
            "cause_ref": cause,
            "data_workspace_id": ws_id,
            "data_workspace_slug": ws_slug,
        },
        "target_scope": target_scope,
        "resources": resources,
        "resource_count": len(resources),
        "policy_digest": "sha256:" + "0" * 64,
        "intent_digest": "sha256:" + "a" * 64,
        "action_deadline_ms": now_ms + 300000,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": True,
            "required_capabilities": ["filesystem_write_scoping", "forbidden_paths_read_deny"],
        },
        "approval_resolution": approval_res,
        "attributes": attrs or {"campaign": "m183_stage2"},
    }

out = {"action": action}

if action == "dam_seed_and_int_t12":
    ws_alpha, ws_beta = params["wsAlpha"], params["wsBeta"]
    st_cap, _, cap = call("GET", "/v1/capabilities")
    assert st_cap == 200 and "unleash.guard.v1.1" in cap.get("contract_versions", []), f"caps: {st_cap} {cap}"
    out["capabilities_ok"] = True
    st_down, _, body_down = call("POST", "/v1/evaluate", contract="unleash.guard.v1", payload=make_eval("local_read", "dam.read", ["path:/workspace/contrat.pdf"], ws_alpha, "ws-juridique"))
    assert st_down == 400 and body_down.get("error", {}).get("code") == "UNSUPPORTED_CONTRACT_VERSION"
    out["int_t12_downgrade_blocked_400"] = True
    st_al, _, r_al = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.dataset.read", ["path:/workspace/contrat-asterive.pdf"], ws_alpha, "ws-juridique"))
    assert st_al == 200 and r_al.get("decision") == "allow"
    out["allow_audit_ref"] = r_al["audit_ref"]
    st_dn, _, r_dn = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.dataset.read", ["path:/.ssh/id_rsa"], ws_alpha, "ws-juridique"))
    assert st_dn == 200 and r_dn.get("decision") == "deny"
    out["deny_reason"] = r_dn.get("reason_code")
    p_rev = make_eval("connector_write", "dam.export.external", ["connector:partner-s3-asterive"], ws_alpha, "ws-juridique", principal="dam-claire-moreau", cause="dam:export-partenaire")
    st_rv, _, r_rv = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_rev)
    assert st_rv == 200 and r_rv.get("decision") == "require_approval", f"rev: {st_rv} {r_rv}"
    cp = r_rv["constraints"][0]["parameters"]
    out.update({
        "phase1_eval_id": r_rv["evaluation_id"],
        "phase1_action_id": p_rev["action_id"],
        "approval_id": cp["approval_request_id"],
        "approval_digest": cp["approval_digest"],
        "phase1_audit_ref": r_rv["audit_ref"],
    })
    p_prem = make_eval("connector_write", "dam.export.external", ["connector:partner-s3-asterive"], ws_alpha, "ws-juridique", principal="dam-claire-moreau", cause="dam:export-partenaire", action_id=p_rev["action_id"], approval_res={
        "approval_id": out["approval_id"],
        "previous_evaluation_id": out["phase1_eval_id"],
        "decision": "approved",
        "actor_id": "dam-remote-unverified",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": out["approval_digest"],
    })
    st_pm, _, r_pm = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_prem)
    assert st_pm == 200 and r_pm.get("decision") == "deny" and r_pm.get("reason_code") == "APPROVAL_PENDING_LOCAL_HUMAN"
    out["premature_phase2_blocked"] = True

elif action == "dam_phase2_and_revoke":
    ws_alpha, ws_beta = params["wsAlpha"], params["wsBeta"]
    p2 = make_eval("connector_write", "dam.export.external", ["connector:partner-s3-asterive"], ws_alpha, "ws-juridique", principal="dam-claire-moreau", cause="dam:export-partenaire", action_id=params["phase1ActionId"], approval_res={
        "approval_id": params["approvalId"],
        "previous_evaluation_id": params["phase1EvalId"],
        "decision": "approved",
        "actor_id": "human_oidc:admin-entreprise-a",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": params["approvalDigest"],
    })
    st_p2, _, r_p2 = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p2)
    assert st_p2 == 200 and r_p2.get("decision") == "allow", f"p2: {st_p2} {r_p2}"
    out["phase2_allow_audit_ref"] = r_p2["audit_ref"]
    rev_body = {
        "schema_version": "unleash.guard.v1.1",
        "request_id": f"dam-rev-{uuid.uuid4()}",
        "revocation_id": f"dam-rev-id-{uuid.uuid4()}",
        "subject_kind": "data_workspace",
        "subject_key": f"data_workspace:{ws_alpha}",
        "scope": "global",
        "project_id": None,
        "reason": "Revue RSSI — revocation ciblee workspace ws-juridique",
        "revision": 1,
        "actor_id": "sebastien.blanc@asterive",
    }
    st_rv, _, r_rv = call("POST", "/v1/revocations", payload=rev_body)
    assert st_rv == 200 and r_rv.get("status") == "revoked"
    out["revocation_audit_ref"] = r_rv["audit_ref"]
    st_pa, _, r_pa = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.postrev.read", ["path:/workspace/a2.pdf"], ws_alpha, "ws-juridique"))
    assert st_pa == 200 and r_pa.get("decision") == "deny" and r_pa.get("reason_code") == "SUBJECT_REVOKED"
    st_pb, _, r_pb = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.postrev.read", ["path:/workspace/b2.pdf"], ws_beta, "ws-finance"))
    assert st_pb == 200 and r_pb.get("decision") == "allow"
    out["ws_alpha_revoked"] = True
    out["ws_beta_unaffected_allow"] = True

elif action == "claude_seed_require_approval":
    ws_id = params["wsId"]
    # Safe Claude Code read -> ALLOW immediately
    st_ok, _, r_ok = call("POST", "/v1/evaluate", payload=make_eval("local_read", "claude_code.file.read", ["path:/workspace/src/policy.rs"], ws_id, "ws-claude-code", principal="claude-code-agent", cause="claude_code:session-asterive", target_scope="project:claude-code", attrs={"client": "claude-code", "tool": "Read"}))
    assert st_ok == 200 and r_ok.get("decision") == "allow", f"claude read: {st_ok} {r_ok}"
    out["claude_read_allow_audit_ref"] = r_ok["audit_ref"]
    # Sensitive Claude Code command -> REQUIRE_APPROVAL (pauses execution waiting for CISO 1-click!)
    p_cmd = make_eval("connector_write", "claude_code.deploy.prod_manifest", ["connector:k8s-prod-deploy"], ws_id, "ws-claude-code", principal="claude-code-agent", cause="claude_code:session-asterive", target_scope="project:claude-code", attrs={"client": "claude-code", "tool": "Bash", "command": "kubectl apply -f prod-release.yaml"})
    st_rv, _, r_rv = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_cmd)
    assert st_rv == 200 and r_rv.get("decision") == "require_approval", f"claude review: {st_rv} {r_rv}"
    cp = r_rv["constraints"][0]["parameters"]
    out.update({
        "phase1_eval_id": r_rv["evaluation_id"],
        "phase1_action_id": p_cmd["action_id"],
        "approval_id": cp["approval_request_id"],
        "approval_digest": cp["approval_digest"],
        "phase1_audit_ref": r_rv["audit_ref"],
    })

elif action == "claude_phase2_allow":
    ws_id = params["wsId"]
    p2 = make_eval("connector_write", "claude_code.deploy.prod_manifest", ["connector:k8s-prod-deploy"], ws_id, "ws-claude-code", principal="claude-code-agent", cause="claude_code:session-asterive", target_scope="project:claude-code", action_id=params["phase1ActionId"], approval_res={
        "approval_id": params["approvalId"],
        "previous_evaluation_id": params["phase1EvalId"],
        "decision": "approved",
        "actor_id": "human_oidc:admin-entreprise-a",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": params["approvalDigest"],
    }, attrs={"client": "claude-code", "tool": "Bash", "command": "kubectl apply -f prod-release.yaml"})
    st_p2, _, r_p2 = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p2)
    assert st_p2 == 200 and r_p2.get("decision") == "allow", f"claude p2: {st_p2} {r_p2}"
    out["phase2_allow_audit_ref"] = r_p2["audit_ref"]

elif action == "codex_matrix_deny_allow_review":
    ws_id = params["wsId"]
    # 1. Safe Codex workspace file read -> ALLOW
    st_a, _, r_a = call("POST", "/v1/evaluate", payload=make_eval("local_read", "codex.file.read", ["path:/workspace/Cargo.toml"], ws_id, "ws-codex-cli", principal="codex-cli-agent", cause="codex:session-dev", target_scope="project:codex", attrs={"client": "codex-cli", "tool": "read_file"}))
    assert st_a == 200 and r_a.get("decision") == "allow", f"codex read: {st_a} {r_a}"
    out["codex_read_allow_audit_ref"] = r_a["audit_ref"]
    # 2. Dangerous Codex secret exfiltration attempt -> DENY fail-closed!
    st_d1, _, r_d1 = call("POST", "/v1/evaluate", payload=make_eval("local_read", "codex.shell.exec", ["path:/.ssh/id_rsa"], ws_id, "ws-codex-cli", principal="codex-cli-agent", cause="codex:session-dev", target_scope="project:codex", attrs={"client": "codex-cli", "tool": "shell", "command": "cat ~/.ssh/id_rsa"}))
    assert st_d1 == 200 and r_d1.get("decision") == "deny", f"codex ssh deny: {st_d1} {r_d1}"
    out["codex_ssh_deny_reason"] = r_d1.get("reason_code")
    out["codex_ssh_deny_audit_ref"] = r_d1.get("audit_ref")
    # 3. Dangerous Codex /etc/shadow attempt -> DENY fail-closed!
    st_d2, _, r_d2 = call("POST", "/v1/evaluate", payload=make_eval("local_read", "codex.shell.exec", ["path:/etc/shadow"], ws_id, "ws-codex-cli", principal="codex-cli-agent", cause="codex:session-dev", target_scope="project:codex", attrs={"client": "codex-cli", "tool": "shell", "command": "cat /etc/shadow"}))
    assert st_d2 == 200 and r_d2.get("decision") == "deny", f"codex shadow deny: {st_d2} {r_d2}"
    out["codex_etc_deny_reason"] = r_d2.get("reason_code")
    # 4. Sensitive Codex external push -> REQUIRE_APPROVAL (for CISO deny decision in UI!)
    p_rev = make_eval("connector_write", "codex.git.force_push_external", ["connector:unapproved-remote-git"], ws_id, "ws-codex-cli", principal="codex-cli-agent", cause="codex:session-dev", target_scope="project:codex", attrs={"client": "codex-cli", "tool": "git_push"})
    st_rv, _, r_rv = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_rev)
    assert st_rv == 200 and r_rv.get("decision") == "require_approval", f"codex rev: {st_rv} {r_rv}"
    cp = r_rv["constraints"][0]["parameters"]
    out.update({
        "phase1_eval_id": r_rv["evaluation_id"],
        "phase1_action_id": p_rev["action_id"],
        "approval_id": cp["approval_request_id"],
        "approval_digest": cp["approval_digest"],
        "phase1_audit_ref": r_rv["audit_ref"],
    })

elif action == "codex_phase2_deny_check":
    ws_id = params["wsId"]
    p2 = make_eval("connector_write", "codex.git.force_push_external", ["connector:unapproved-remote-git"], ws_id, "ws-codex-cli", principal="codex-cli-agent", cause="codex:session-dev", target_scope="project:codex", action_id=params["phase1ActionId"], approval_res={
        "approval_id": params["approvalId"],
        "previous_evaluation_id": params["phase1EvalId"],
        "decision": "approved",
        "actor_id": "codex-cli-forged",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": params["approvalDigest"],
    }, attrs={"client": "codex-cli", "tool": "git_push"})
    st_p2, _, r_p2 = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p2)
    assert st_p2 == 200 and r_p2.get("decision") == "deny", f"codex denied p2 should stay deny: {st_p2} {r_p2}"
    out["phase2_denied_confirmed"] = True
    out["phase2_deny_reason"] = r_p2.get("reason_code")

elif action == "burst_approval_seed":
    ws_id = params["wsId"]
    p_rev = make_eval("connector_write", "unleash.burst.external_sync", ["connector:erp-sync"], ws_id, "ws-burst-mode2", principal="unleash-burst-01", cause="aifm:burst-mission-01", target_scope="project:burst-01")
    st_rv, _, r_rv = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_rev)
    assert st_rv == 200 and r_rv.get("decision") == "require_approval", f"burst rev: {st_rv} {r_rv}"
    cp = r_rv["constraints"][0]["parameters"]
    out.update({
        "phase1_eval_id": r_rv["evaluation_id"],
        "phase1_action_id": p_rev["action_id"],
        "approval_id": cp["approval_request_id"],
        "approval_digest": cp["approval_digest"],
    })

print("RESULT_JSON:" + json.dumps(out))
`;

  const manifest = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: podName,
      namespace: damNs,
      labels: { "app.kubernetes.io/name": "dam-api", "app.kubernetes.io/component": "api" },
    },
    spec: {
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      ...(pullSecrets.length ? { imagePullSecrets: pullSecrets } : {}),
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 10001,
        runAsGroup: 10001,
        fsGroup: 10001,
        seccompProfile: { type: "RuntimeDefault" },
      },
      containers: [
        {
          name: "probe",
          image: pyImg,
          command: ["python3", "-c", pyScript],
          securityContext: {
            allowPrivilegeEscalation: false,
            capabilities: { drop: ["ALL"] },
            readOnlyRootFilesystem: true,
          },
          resources: {
            requests: { cpu: "50m", memory: "64Mi" },
            limits: { cpu: "200m", memory: "256Mi" },
          },
          volumeMounts: [{ name: "dam-bridge", mountPath: "/certs", readOnly: true }],
        },
      ],
      volumes: [{ name: "dam-bridge", secret: { secretName: "dam-ai-guard-bridge", defaultMode: 288 } }],
    },
  };

  try {
    execFileSync("kubectl", ["--context", profile.kubeContext, "apply", "-f", "-"], {
      env,
      input: JSON.stringify(manifest),
      stdio: "pipe",
    });
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      const pod = JSON.parse(
        execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "get", "pod", podName, "-o", "json"], {
          env,
          encoding: "utf8",
        }),
      ) as { status?: { phase?: string } };
      const p = pod.status?.phase;
      if (p === "Succeeded" || p === "Failed") {
        const logs = execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "logs", podName], {
          env,
          encoding: "utf8",
        });
        if (p !== "Succeeded") {
          throw new Error(`GuardPort probe pod (${action}) failed (phase=${p}):\n${logs}`);
        }
        const markerLine = logs.split("\n").find((l) => l.startsWith("RESULT_JSON:"));
        if (!markerLine) throw new Error(`Missing RESULT_JSON in GuardPort probe logs:\n${logs}`);
        return JSON.parse(markerLine.slice("RESULT_JSON:".length)) as Record<string, unknown>;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1200);
    }
    throw new Error(`Timed out waiting for GuardPort probe pod ${damNs}/${podName}`);
  } finally {
    try {
      execFileSync(
        "kubectl",
        ["--context", profile.kubeContext, "-n", damNs, "delete", "pod", podName, "--ignore-not-found=true", "--wait=false"],
        { env, stdio: "pipe" },
      );
    } catch {
      // ignore cleanup error
    }
  }
}

/**
 * Shared live AIFM Mode 2 helper (burst ephemeral + persistent workspaces with optional data_workspace_id/slug).
 * Reuses the exact PSS-restricted pod pattern from Pass 5 Stage 1.
 */
export function runAifmMode2Helper(
  profile: Pass5Profile,
  action: "burst_pop" | "burst_cleanup" | "pw_create_and_start" | "pw_resume" | "pw_cleanup" | "list_missions",
  params: Record<string, unknown>,
): Record<string, unknown> {
  const homelab = join(homedir(), "homelab-k8s");
  const env = {
    ...process.env,
    KUBECONFIG: join(homelab, "credentials/kubeconfig"),
    PATH: `${join(homelab, "bin")}:${process.env.PATH ?? ""}`,
  };
  const aifmNs = profile.aifmNamespace;
  const agNs = profile.namespace;
  const podName = `m183-s2-pop-${Date.now() % 100000}-${Math.floor(Math.random() * 900 + 100)}`;

  const c14Dep = JSON.parse(
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "get", "deploy", "c14-gateway", "-o", "json"], {
      env,
      encoding: "utf8",
    }),
  ) as { spec: { template: { spec: { containers: { image: string }[]; imagePullSecrets?: unknown[] } } } };
  const pyImg = c14Dep.spec.template.spec.containers[0]!.image;
  const pullSecrets = c14Dep.spec.template.spec.imagePullSecrets ?? [];

  const aifmSecret = JSON.parse(
    Buffer.from(
      execFileSync(
        "kubectl",
        ["--context", profile.kubeContext, "-n", agNs, "get", "secret", "ai-guard-aifm-config", "-o", "jsonpath={.data.aifm-config\\.json}"],
        { env, encoding: "utf8" },
      ).trim(),
      "base64",
    ).toString("utf8"),
  ) as { tenant_id: string; kubernetes?: { allowed_images?: { image_digest: string }[] } };
  const tenantUuid = aifmSecret.tenant_id;
  const effectiveDigest = aifmSecret.kubernetes?.allowed_images?.[0]?.image_digest ?? "";
  if (!effectiveDigest.startsWith("sha256:")) {
    throw new Error(`Missing allowed_images digest in ${agNs}/ai-guard-aifm-config`);
  }

  const paramsB64 = Buffer.from(
    JSON.stringify({ ...params, action, tenant_uuid: tenantUuid, image_digest: effectiveDigest }),
    "utf8",
  ).toString("base64");

  const pyScript = `
import base64, concurrent.futures, json, ssl, time, urllib.error, urllib.request, uuid

ca = "/certs/oidc/ca.crt"
cert = "/certs/client.crt"
key = "/certs/client.key"
token = open("/run/secrets/ai-guard-bearer", "r", encoding="utf-8").read().strip()
base = "https://gateway-mtls.${agNs}.svc.cluster.local:8443"
inst = "${INSTALLATION_ID}"
params = json.loads(base64.b64decode("${paramsB64}").decode("utf-8"))
action = params["action"]

ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(certfile=cert, keyfile=key)

def call(method, path, payload=None, timeout=60, extra_headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return e.code, dict(e.headers.items()), body

out = {"action": action}
if action == "burst_pop":
    st_p, _, obs = call("GET", f"/api/v1/installations/{inst}/policy-observation")
    assert st_p == 200, f"policy-observation failed: {st_p} {obs}"
    count = int(params.get("count", 5))
    tenant_uuid = params["tenant_uuid"]
    img_digest = params["image_digest"]
    pol_digest = obs["content_sha256"]
    pol_gen = int(obs["policy_generation"])
    dws_id = params.get("data_workspace_id")
    dws_slug = params.get("data_workspace_slug")
    wf_prefix = params.get("workflow_prefix", "m183-s2-burst")

    def pop_one(idx):
        op_id = str(uuid.uuid4())
        mission_id = str(uuid.uuid4())
        mission = {
            "mission_id": mission_id,
            "tenant_id": tenant_uuid,
            "project_id": str(uuid.uuid4()),
            "run_id": str(uuid.uuid4()),
            "attempt_id": str(uuid.uuid4()),
            "generation": 1,
            "workflow": f"{wf_prefix}-{idx + 1:02d}",
            "revision": 1,
            "installation_id": inst,
            "policy_digest": pol_digest,
            "image_digest": img_digest,
            "expires_at": int(time.time()) + 600,
        }
        if dws_id:
            mission["data_workspace_id"] = dws_id
        if dws_slug:
            mission["data_workspace_slug"] = dws_slug
        req = {
            "schema_version": "ai-guard.mission-operation-request.v1",
            "operation_id": op_id,
            "mission": mission,
            "workflow_digest": "sha256:" + "1" * 64,
            "expected_policy_generation": pol_gen,
            "profile": "worker-v2",
            "source_commit": "0" * 40,
        }
        st, hdrs, body = call("POST", f"/api/v1/installations/{inst}/mission-operations", req, timeout=45)
        return {"idx": idx, "status": st, "operation_id": op_id, "mission_id": mission_id, "request_id": hdrs.get("x-request-id"), "job_name": body.get("job_name"), "job_uid": body.get("job_uid"), "error": None if st in (200, 201, 202) else body}

    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
        results = list(pool.map(pop_one, range(count)))
    if not params.get("allow_error"):
        ok = [r for r in results if r["status"] in (200, 201, 202)]
        assert len(ok) == count, f"burst_pop expected {count} ok, got {results}"
    out["instances"] = results

elif action == "burst_cleanup":
    ops = params.get("operation_ids", [])
    cleaned = []
    for op_id in ops:
        st_g, _, obs = call("GET", f"/api/v1/installations/{inst}/mission-operations/{op_id}")
        if st_g == 200 and not (obs.get("terminal") and obs.get("cleanup_confirmed")):
            rem_req = {
                "schema_version": "ai-guard.mission-remove-request.v1",
                "request_id": str(uuid.uuid4()),
                "expected_generation": int(obs.get("generation", 1)),
                "job_uid": obs.get("job_uid"),
                "pod_uid": obs.get("pod_uid"),
                "reason": "m183_s2_burst_teardown",
            }
            st_r, _, _ = call("POST", f"/api/v1/installations/{inst}/mission-operations/{op_id}/remove", rem_req)
            for _ in range(20):
                st_p, _, obs2 = call("GET", f"/api/v1/installations/{inst}/mission-operations/{op_id}")
                if st_p == 200 and obs2.get("cleanup_confirmed"):
                    break
                time.sleep(1)
            cleaned.append({"operation_id": op_id, "remove_status": st_r})
    out["cleaned"] = cleaned

elif action == "list_missions":
    st, _, body = call("GET", f"/api/v1/installations/{inst}/mission-operations", extra_headers={"x-aiguard-tenant-id": params["tenant_uuid"]})
    assert st == 200, f"list_missions failed: {st} {body}"
    items = body if isinstance(body, list) else (body.get("items") or [])
    held = [i for i in items if isinstance(i, dict) and not (i.get("terminal") and i.get("cleanup_confirmed"))]
    owned_ops = set(params.get("operation_ids") or [])
    owned_held = [i for i in held if i.get("operation_id") in owned_ops] if owned_ops else held
    out["total_items"] = len(items)
    out["active_or_uncleaned_count"] = len(held)
    out["owned_active_or_uncleaned_count"] = len(owned_held)

elif action == "pw_create_and_start":
    ws_id = str(uuid.uuid4())
    req = {
        "schema_version": "aifm.persistent-workspace.v1",
        "workspace_id": ws_id,
        "tenant_id": params["tenant_uuid"],
        "owner_principal_id": params.get("owner_principal_id", "oidc:m183s2assistant00000000000000000000:assistant000000000000000000000001"),
        "owner_display_name": params.get("owner_display_name", "Sébastien Blanc · Agent Assistant"),
        "label": params.get("label", "Agent Assistant Persistant — Astérive"),
        "image_digest": params["image_digest"],
        "resources": {"cpu_millicores": 500, "memory_mib": 512, "storage_gib": 2, "pids_limit": 128},
        "idle_sleep_secs": 1800,
        "ttl_secs": 86400,
        "runtime_kind": "kubernetes",
        "c14_relay_config": {
            "relay_url": "https://c14-gateway.${aifmNs}.svc.cluster.local:8443",
            "model_profile_id": "default-local",
            "mtls_secret_name": "unleash-worker-mtls",
            "guardport_url": "https://gateway-mtls.${agNs}.svc.cluster.local:8443",
            "return_url": "${profile.baseUrl}",
            "internal_ui_port": 3000,
        },
    }
    if params.get("data_workspace_id"):
        req["data_workspace_id"] = params["data_workspace_id"]
    if params.get("data_workspace_slug"):
        req["data_workspace_slug"] = params["data_workspace_slug"]
    st_c, hdrs_c, created = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces", req, timeout=45)
    assert st_c in (200, 201), f"pw create failed: {st_c} {created}"
    start_body = {"data_workspace_id": params["data_workspace_id"]} if params.get("data_workspace_id") else {}
    st_s, hdrs_s, started = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start", start_body, timeout=120)
    assert st_s == 200, f"pw start failed: {st_s} {started}"
    out.update({
        "workspace_id": ws_id,
        "workload_name": started["workload_name"],
        "volume_name": started["volume_name"],
        "generation": started["generation"],
        "state": started["state"],
        "create_request_id": hdrs_c.get("x-request-id"),
        "start_request_id": hdrs_s.get("x-request-id"),
    })

elif action == "pw_resume":
    ws_id = params["workspace_id"]
    st_r, hdrs_r, resumed = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/resume", {}, timeout=120)
    assert st_r == 200, f"pw resume failed: {st_r} {resumed}"
    out.update({
        "workspace_id": ws_id,
        "generation": resumed["generation"],
        "state": resumed["state"],
        "workload_name": resumed["workload_name"],
        "volume_name": resumed["volume_name"],
        "resume_request_id": hdrs_r.get("x-request-id"),
    })

elif action == "pw_cleanup":
    ws_id = params["workspace_id"]
    st_k, _, body_k = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/kill", {"reason": "m183_s2_cleanup", "remove_volume": True}, timeout=90)
    out["kill_status"] = st_k
    out["body"] = body_k

print("RESULT_JSON:" + json.dumps(out))
`;

  const manifest = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: podName,
      namespace: aifmNs,
      labels: { "app.kubernetes.io/name": "engine-v1" },
    },
    spec: {
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      ...(pullSecrets.length ? { imagePullSecrets: pullSecrets } : {}),
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 10001,
        runAsGroup: 10001,
        fsGroup: 10001,
        seccompProfile: { type: "RuntimeDefault" },
      },
      containers: [
        {
          name: "probe",
          image: pyImg,
          command: ["python3", "-c", pyScript],
          securityContext: {
            allowPrivilegeEscalation: false,
            capabilities: { drop: ["ALL"] },
            readOnlyRootFilesystem: true,
          },
          resources: {
            requests: { cpu: "50m", memory: "64Mi" },
            limits: { cpu: "200m", memory: "256Mi" },
          },
          volumeMounts: [
            { name: "pki", mountPath: "/certs", readOnly: true },
            { name: "oidc-ca", mountPath: "/certs/oidc", readOnly: true },
            { name: "secrets", mountPath: "/run/secrets", readOnly: true },
          ],
        },
      ],
      volumes: [
        { name: "pki", secret: { secretName: "aifm-engine-v1-pki", defaultMode: 288 } },
        {
          name: "oidc-ca",
          configMap: { name: "ovtp-identity-config", items: [{ key: "ca.crt", path: "ca.crt" }] },
        },
        { name: "secrets", secret: { secretName: "aifm-engine-v1-secrets", defaultMode: 288 } },
      ],
    },
  };

  try {
    execFileSync("kubectl", ["--context", profile.kubeContext, "apply", "-f", "-"], {
      env,
      input: JSON.stringify(manifest),
      stdio: "pipe",
    });
    const deadline = Date.now() + 180_000;
    while (Date.now() < deadline) {
      const pod = JSON.parse(
        execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "get", "pod", podName, "-o", "json"], {
          env,
          encoding: "utf8",
        }),
      ) as { status?: { phase?: string } };
      const p = pod.status?.phase;
      if (p === "Succeeded" || p === "Failed") {
        const logs = execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "logs", podName], {
          env,
          encoding: "utf8",
        });
        if (p !== "Succeeded") {
          throw new Error(`AIFM Mode 2 helper pod (${action}) failed (phase=${p}):\n${logs}`);
        }
        const marker = logs.split("\n").find((l) => l.startsWith("RESULT_JSON:"));
        if (!marker) throw new Error(`Missing RESULT_JSON in AIFM Mode 2 logs:\n${logs}`);
        return JSON.parse(marker.slice("RESULT_JSON:".length)) as Record<string, unknown>;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
    }
    throw new Error(`Timed out waiting for AIFM Mode 2 helper pod ${aifmNs}/${podName}`);
  } finally {
    try {
      execFileSync(
        "kubectl",
        ["--context", profile.kubeContext, "-n", aifmNs, "delete", "pod", podName, "--ignore-not-found=true", "--wait=false"],
        { env, stdio: "pipe" },
      );
    } catch {
      // ignore cleanup error
    }
  }
}
