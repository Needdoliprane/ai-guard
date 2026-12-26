import { defineConfig } from "@playwright/test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { resolvePinnedLocalSpkiArgs } from "../helpers/local-tls-spki.ts";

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

function resolveSpkiArgs(): string[] {
  const campaign = (process.env.OVPT_CAMPAIGN || "qa-cloud").trim();
  if (campaign === "local-sqlite" || campaign === "mysql-ha") {
    return [];
  }
  const raw = JSON.parse(readFileSync(resolve("./e2e/env-profiles.json"), "utf8")) as {
    profiles: Record<string, EnvProfileConfig>;
  };
  const found = raw.profiles[campaign];
  if (!found) return [];
  const caPath = expandHome(found.caFile);
  return resolvePinnedLocalSpkiArgs(
    found.baseUrl,
    [found.ssoUrl, found.wsProxyUrl, found.aifmUrl],
    caPath,
  );
}

const campaign = (process.env.OVPT_CAMPAIGN || "qa-cloud").trim();
const isDevReplay = campaign.startsWith("dev-");
const executablePath = resolveChromiumExecutable();
const spkiArgs = resolveSpkiArgs();
// Standard v5.3: human-paced slowMo 850-1000ms for QA/local films, 0ms for DEV functional replays (`video: off`)
const slowMo = isDevReplay ? 0 : Number(process.env.OVPT_DEMO_SLOW_MO ?? "850");

export default defineConfig({
  testDir: "./stage2-journeys",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: isDevReplay ? 1 : 0,
  timeout: 480_000,
  expect: {
    timeout: 30_000,
  },
  reporter: [["list"]],
  use: {
    headless: true,
    viewport: { width: 1920, height: 1080 },
    ignoreHTTPSErrors: false,
    trace: "off",
    screenshot: "off",
    video: "off",
    launchOptions: {
      ...(slowMo > 0 ? { slowMo } : {}),
      ...(executablePath ? { executablePath } : {}),
      ...(spkiArgs.length > 0 ? { args: spkiArgs } : {}),
    },
  },
});
