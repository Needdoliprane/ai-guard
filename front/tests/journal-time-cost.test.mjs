import test from "node:test";
import assert from "node:assert/strict";
import * as display from "../src/human-display.ts";

test("FIAB-1059: partage les formateurs du journal sans modifier les libellés bilingues (reconciled with FIAB-777 timeStyle long)", () => {
  const now = Date.parse("2026-12-17T15:00:00Z");
  const rows = [0, 5, 45, 300, 7200, 172800, 3200000].map((seconds) => new Date(now - seconds * 1000).toISOString());
  const reference = new Map(
    ["fr", "en"].map((lang) => {
      const tag = lang === "fr" ? "fr-FR" : "en-US";
      const exact = new Intl.DateTimeFormat(tag, { dateStyle: "medium", timeStyle: "long" });
      const date = new Intl.DateTimeFormat(tag, { dateStyle: "medium" });
      const rel = new Intl.RelativeTimeFormat(lang, { numeric: "auto", style: "short" });
      const labels = [
        lang === "fr" ? "à l’instant" : "just now",
        lang === "fr" ? "à l’instant" : "just now",
        rel.format(-45, "second"),
        rel.format(-5, "minute"),
        rel.format(-2, "hour"),
        rel.format(-2, "day"),
        date.format(new Date(rows[6])),
      ];
      return [lang, rows.map((iso, i) => ({ exact: exact.format(new Date(iso)), relative: labels[i] }))];
    }),
  );
  const dates = Intl.DateTimeFormat;
  const relative = Intl.RelativeTimeFormat;
  const series = [];
  for (const n of [0, 1, 7, 25, 100, 500, 1000]) {
    let count = 0;
    const tally = {
      construct(original, args) {
        count++;
        return Reflect.construct(original, args);
      },
    };
    Intl.DateTimeFormat = new Proxy(dates, tally);
    Intl.RelativeTimeFormat = new Proxy(relative, tally);
    try {
      for (const lang of ["fr", "en"]) {
        const formats = display.relativeTimeFormats?.(lang);
        for (let i = 0; i < n; i++) {
          const sample = i % rows.length;
          assert.deepEqual(display.formatRelativeTime(rows[sample], lang, now, formats), reference.get(lang)[sample]);
        }
        assert.deepEqual(
          display.formatRelativeTime(null, lang, now, formats),
          lang === "fr"
            ? { relative: "Non observé", exact: "Date inconnue" }
            : { relative: "Not observed", exact: "Unknown timestamp" },
        );
      }
    } finally {
      Intl.DateTimeFormat = dates;
      Intl.RelativeTimeFormat = relative;
    }
    series.push([n, count]);
  }
  assert.deepEqual(series.map((x) => x[1]), [0, 2, 6, 6, 6, 6, 6], "FIAB-1059: at most 6 formatter constructions across 1000 bilingual rows");
});
