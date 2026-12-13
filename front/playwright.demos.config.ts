import { defineConfig, devices } from "@playwright/test";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { resolvePinnedLocalSpkiArgs } from "./e2e/helpers/local-tls-spki.ts";

/**
 * Resolves the local Chromium executable (reusing Playwright's cached revision
 * on offline workstations or an explicit PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH).
 */
function resolveChromiumExecutable(): string | undefined {
  const override = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (override && existsSync(override)) return override;

  const cacheDirs = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    join(homedir(), "Library", "Caches", "ms-playwright"),
    join(homedir(), ".cache", "ms-playwright"),
  ].filter((d): d is string => Boolean(d && existsSync(d)));

  for (const dir of cacheDirs) {
    const entries = readdirSync(dir)
      .filter((name) => /^chromium-\d+$/.test(name))
      .sort((a, b) => Number(b.slice("chromium-".length)) - Number(a.slice("chromium-".length)));
    for (const entry of entries) {
      const candidates = [
        join(dir, entry, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"),
        join(dir, entry, "chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"),
        join(dir, entry, "chrome-linux", "chrome"),
        join(dir, entry, "chrome-linux64", "chrome"),
      ];
      for (const candidate of candidates) {
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  return undefined;
}

const executablePath = resolveChromiumExecutable();
const slowMo = Number(process.env.AI_GUARD_DEMO_SLOW_MO || "600");
const demoLiveUrl = process.env.AI_GUARD_LIVE_URL || "https://127.0.0.1:18444";
const spkiArgs = resolvePinnedLocalSpkiArgs(demoLiveUrl);

/**
 * Reusable Playwright Demo Video Suite configuration (`npm run test:e2e:demos`).
 * Standard OVPT v2 YouTube 1080p, Zero-Cheat & Quadruple-Oracle:
 * - Native 1920x1080 Full HD framing
 * - Human-paced slowMo (600ms default)
 * - Pre-authenticated outside the recorded BrowserContext (zero login screen, zero secrets in video)
 * - Exports demo.mp4 (H.264 High CRF 18 30fps yuv420p +faststart verified via ffprobe)
 *   + thumbnail.png + chapters.txt + youtube-description.md + steps/*.png + backend-probes.json + summary.md
 */
export default defineConfig({
  testDir: "./e2e/demos",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 240_000,
  expect: {
    timeout: 20_000,
  },
  reporter: [["list"]],
  outputDir: "test-results/demo-artifacts",
  use: {
    baseURL: process.env.AI_GUARD_LIVE_URL || "https://127.0.0.1:18444",
    acceptDownloads: true,
    viewport: { width: 1920, height: 1080 },
    trace: "off",
    screenshot: "off",
    video: {
      mode: "on",
      size: { width: 1920, height: 1080 },
    },
    launchOptions: {
      slowMo,
      ...(executablePath ? { executablePath } : {}),
      ...(spkiArgs.length > 0 ? { args: spkiArgs } : {}),
    },
  },
  projects: [
    {
      name: "chromium-demos",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1920, height: 1080 },
        video: {
          mode: "on",
          size: { width: 1920, height: 1080 },
        },
      },
    },
  ],
});
