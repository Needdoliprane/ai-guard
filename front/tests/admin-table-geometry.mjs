import assert from "node:assert/strict";

/** An accessible caption must keep its name without widening the mobile page. */
export async function checkAdminViewport(page) {
  const size = await page.locator(".ov-groups-memberships").evaluate((table) => {
    const caption = table.caption;
    const rect = caption?.getBoundingClientRect();
    return {
      viewport: window.innerWidth,
      document: document.documentElement.scrollWidth,
      rows: table.tBodies[0]?.rows.length ?? 0,
      hasCaption: Boolean(caption?.textContent?.trim()),
      captionWidth: rect?.width ?? 0,
      captionHeight: rect?.height ?? 0,
    };
  });
  assert.ok(size.rows > 0 && size.hasCaption, "expected a populated, named membership table");
  assert.ok(size.document <= size.viewport + 1,
    `membership page is ${size.document}px wide in a ${size.viewport}px viewport`);
  assert.ok(size.captionWidth > 0 && size.captionWidth <= 1 && size.captionHeight > 0 && size.captionHeight <= 1,
    `visually hidden caption occupies ${size.captionWidth} × ${size.captionHeight}px`);
  return size;
}
