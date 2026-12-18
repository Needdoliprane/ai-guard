import { defineConfig, devices } from "@playwright/test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { resolvePinnedLocalSpkiArgs } from "./e2e/helpers/local-tls-spki.ts";

interface EnvProfileConfig {
  campaign: string;
  env: "dev" | "qa";
  profile: "cloud" | "airgap";
  baseUrl: string;
  wsProxyUrl: string;
  ssoUrl: string;
  aifmUrl: string;
  caFile: string;
}

function expandHome(p: string): string {
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

function resolveProfile(): EnvProfileConfig {
  const env = (process.env.OVPT_TARGET_ENV || "dev") as "dev" | "qa";
  const profile = (process.env.OVPT_TARGET_PROFILE || "cloud") as "cloud" | "airgap";
  const key = `${env}-${profile}`;
  const raw = JSON.parse(readFileSync(resolve("./e2e/env-profiles.json"), "utf8")) as {
    profiles: Record<string, EnvProfileConfig>;
  };
  const found = raw.profiles[key];
  if (!found) {
    throw new Error(`Unknown OVPT campaign profile "${key}" (expected dev|qa × cloud|airgap)`);
  }
  return found;
}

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
        join(
          dir,
          entry,
          "chrome-mac-arm64",
          "Google Chrome for Testing.app",
          "Contents",
          "MacOS",
          "Google Chrome for Testing",
        ),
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

const activeProfile = resolveProfile();
const caPath = expandHome(activeProfile.caFile);
const executablePath = resolveChromiumExecutable();
const slowMo = Number(process.env.OVPT_DEMO_SLOW_MO || "550");
const spkiArgs = resolvePinnedLocalSpkiArgs(
  activeProfile.baseUrl,
  [activeProfile.ssoUrl, activeProfile.wsProxyUrl, activeProfile.aifmUrl],
  caPath,
);

/**
 * Mandat 131 — Single Parameterized Multi-Environment Playwright Suite.
 * Driven strictly by `OVPT_TARGET_ENV=dev|qa` and `OVPT_TARGET_PROFILE=cloud|airgap`
 * via `e2e/env-profiles.json`.
 * Zero `ignoreHTTPSErrors`, zero `page.route` mock, native 1920x1080 human-paced recording.
 */
export default defineConfig({
  testDir: "./e2e/m131",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 360_000,
  expect: {
    timeout: 25_000,
  },
  reporter: [["list"]],
  outputDir: `test-results/m131-${activeProfile.campaign}`,
  use: {
    baseURL: activeProfile.baseUrl,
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
      name: `m131-${activeProfile.campaign}`,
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
