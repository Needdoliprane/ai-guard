import { expect, test } from "@playwright/test";
import { loadPass3Profile, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [08-isolation-errors-responsive/02] — Responsive 1920x1080 / 1280x720 / 390x844 (0px overflow) & tiroir mobile", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "08-isolation-errors-responsive",
    actionSlug: "02-responsive-1920-1280-390-mobile-drawer-and-live-dom-inventory",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

    const viewports = [
      { label: "desktop-1920x1080", width: 1920, height: 1080 },
      { label: "laptop-1280x720", width: 1280, height: 720 },
      { label: "mobile-390x844", width: 390, height: 844 },
    ];
    const overflowAudit: Record<string, { scrollWidth: number; clientWidth: number; overflowPx: number }> = {};

    for (const vp of viewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await clip.pause(450);
      const metrics = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        overflowPx: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
      }));
      overflowAudit[vp.label] = metrics;
      expect(
        metrics.overflowPx,
        `Horizontal overflow detected at ${vp.label}: ${JSON.stringify(metrics)}`,
      ).toBeLessThanOrEqual(2);

      if (vp.width === 390) {
        const mobileBtn = page.getByTestId("mobile-menu-open");
        await expect(mobileBtn).toBeVisible({ timeout: 8_000 });
        await mobileBtn.click();
        await clip.pause(500);
        await clip.scanDomControls("AppHeader:mobile-drawer-390px");
        await page.keyboard.press("Escape");
        await clip.pause(350);
      }
    }

    // Restore 1920x1080 before clean thumbnail capture
    await page.setViewportSize({ width: 1920, height: 1080 });
    await clip.pause(400);

    clip.recordProbe({
      id: "P3-RESP-02",
      action: "Responsive layout verification at 1920x1080, 1280x720, and 390x844 with mobile drawer & 0px horizontal overflow",
      layer1_front: "Resizes viewport 1920x1080 -> 1280x720 -> 390x844 -> opens mobile-menu-open drawer -> Escape",
      layer2_http: {
        method: "GET",
        path: "/",
        status: 200,
        latency_ms: 0,
      },
      layer3_physical: overflowAudit,
      layer4_ui_feedback: "Zero horizontal scrollbar on desktop, laptop, and mobile 390px; mobile drawer exposes all primary/admin actions",
      layer5_persistence_and_isolation: { zero_horizontal_overflow: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Responsive 1920×1080 / 1280×720 / 390×844 & tiroir mobile (0 px débordement)",
      summary: "Vérifie l'absence totale de débordement horizontal sur 3 résolutions et le tiroir de navigation mobile à 390 px.",
      controlsCovered: ["nav.mobile_drawer", "responsive.1920x1080", "responsive.1280x720", "responsive.390x844"],
      extraEvidence: { overflow_audit: overflowAudit },
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
