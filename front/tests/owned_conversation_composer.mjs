// Exercise the currently selected live channel. This driver only edits the local draft.
const widths = [[1440, 900], [1024, 768], [375, 812], [320, 568], [667, 375]];

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export async function exerciseConversationComposer({ page, input, snap }) {
  const count = page.locator("#sm-content-count");
  const theme = page.locator("html");
  const originalTheme = await theme.getAttribute("data-theme");
  const originalSize = page.viewportSize();
  check(await input.inputValue() === "", "COMPOSER_REQUIRES_EMPTY_DRAFT");
  let submissions = 0;
  const onRequest = request => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/human/owned/sessions/messages") submissions++;
  };
  page.on("request", onRequest);
  const rows = [];
  async function setTheme(value) {
    await page.setViewportSize({ width: 1440, height: 900 });
    if (await theme.getAttribute("data-theme") === value) return;
    const label = value === "dark" ? "Activer le thème sombre" : "Activer le thème clair";
    await page.getByRole("button", { name: label, exact: true }).click();
    check(await theme.getAttribute("data-theme") === value, "COMPOSER_THEME_UNCHANGED");
  }
  try {
    await input.fill("é".repeat(4096));
    check(await count.textContent() === "8192 / 8192 octets", "COMPOSER_LIMIT_COUNT");
    await input.press("End"); await page.keyboard.insertText("A");
    check(await count.textContent() === "8193 / 8192 octets", "COMPOSER_OVER_LIMIT_COUNT");
    for (const scheme of ["light", "dark"]) {
      await setTheme(scheme);
      for (const [width, height] of widths) {
        await page.setViewportSize({ width, height });
        await input.fill("");
        await input.focus();
        await page.keyboard.insertText("Aé🐙B");
        check(await count.textContent() === "8 / 8192 octets", "COMPOSER_UTF8_COUNT");
        await input.press("End"); await input.press("ArrowLeft"); await input.press("Shift+ArrowLeft");
        const selected = await input.evaluate(field => ({
          focused: field === document.activeElement, start: field.selectionStart, end: field.selectionEnd,
        }));
        check(selected.focused && selected.start === 2 && selected.end === 4, "COMPOSER_SELECTION_MOVED");
        await page.keyboard.insertText("à");
        const result = await input.evaluate(field => {
          const box = field.getBoundingClientRect();
          return { focused: field === document.activeElement, width: innerWidth, height: innerHeight,
            selection_start: field.selectionStart, selection_end: field.selectionEnd,
            bytes: new TextEncoder().encode(field.value).length, overflow: document.documentElement.scrollWidth - innerWidth,
            field_fits: box.left >= -1 && box.right <= innerWidth + 1 };
        });
        check(result.width === width && result.height === height && result.overflow <= 1 && result.field_fits, "COMPOSER_OVERFLOW");
        check(result.focused && result.selection_start === 3 && result.selection_end === 3 &&
          result.bytes === 6 && await input.inputValue() === "AéàB" && await count.textContent() === "6 / 8192 octets", "COMPOSER_REPLACEMENT_LOST");
        await snap(page, `saisie-${scheme}-${width}`, input);
        rows.push({ theme: scheme, ...result, selected_start_before: selected.start, selected_end_before: selected.end });
      }
    }
    await input.fill("");
    check(await count.textContent() === "0 / 8192 octets" && submissions === 0, "COMPOSER_CREATED_SUBMISSION");
    return { rows, exact_limit: 8192, over_limit: 8193, submissions };
  } finally {
    page.off("request", onRequest);
    if (originalTheme === "light" || originalTheme === "dark") await setTheme(originalTheme);
    if (originalSize) await page.setViewportSize(originalSize);
  }
}
