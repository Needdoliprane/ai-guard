import assert from "node:assert/strict";
import { test } from "node:test";
import { formatRelativeTime, relativeTimeFormats, formatDurationSeconds } from "../src/human-display.ts";

const hour = 3600000;
const day = 24 * hour;
const base = Date.parse("2026-02-15T12:00:00Z");
const iso = ms => new Date(ms).toISOString();
for (const locale of ["fr", "en"]) {
  const fr = locale === "fr";
  const tag = fr ? "fr-FR" : "en-US";
  const relative = new Intl.RelativeTimeFormat(locale, { style: "short", numeric: "auto" });

  test("Horloge " + locale + " · absence, texte inconnu et passage d’une langue à l’autre", () => {
    const wrong = relativeTimeFormats(fr ? "en" : "fr");
    for (const empty of [null, undefined, ""]) {
      assert.deepEqual(formatRelativeTime(empty, locale, base), {
        relative: fr ? "Non observé" : "Not observed", exact: fr ? "Date inconnue" : "Unknown timestamp",
      });
    }
    assert.deepEqual(formatRelativeTime("not-a-date", locale, base), {
      relative: fr ? "Inconnu" : "Unknown", exact: "not-a-date",
    });
    const before = base - 600000;
    const value = formatRelativeTime(iso(before), locale, base, wrong);
    assert.equal(value.relative, relative.format(-10, "minute"));
    assert.equal(value.exact, new Date(before).toLocaleString(tag, { dateStyle: "medium", timeStyle: "long" }));
  });

  test("Horloge " + locale + " · frontières secondes, minutes et heures des deux côtés de la lecture", () => {
    const near = fr ? "à l’instant" : "just now";
    const formats = relativeTimeFormats(locale);
    for (const delta of [0, -9500, 9499, 149, -149]) {
      assert.equal(formatRelativeTime(iso(base + delta), locale, base, formats).relative, near);
    }
    const cases = [
      [-9501, -10, "second"], [9500, 10, "second"],
      [59499, 59, "second"], [59500, 1, "minute"],
      [-59500, -59, "second"], [-59501, -1, "minute"],
      [3569999, 59, "minute"], [3570000, 1, "hour"],
      [-3570000, -59, "minute"], [-3570001, -1, "hour"],
      [23 * hour + 1799999, 23, "hour"], [-23 * hour - 1800000, -23, "hour"],
    ];
    for (const [delta, number, unit] of cases) {
      const row = formatRelativeTime(iso(base + delta), locale, base, formats);
      assert.equal(row.relative, relative.format(number, unit), String(delta));
    }
  });

  test("Horloge " + locale + " · dates civiles, heure répétée et seuil de trente jours", () => {
    const old = process.env.TZ;
    const midnight = ms => {
      const d = new Date(ms);
      return Date.UTC(d.getFullYear(), d.getMonth(), d.getDate());
    };
    try {
      for (const tz of ["Europe/Paris", "America/New_York", "Asia/Kathmandu", "Australia/Adelaide", "Pacific/Chatham"]) {
        process.env.TZ = tz;
        const formats = relativeTimeFormats(locale);
        const exact = new Intl.DateTimeFormat(tag, { dateStyle: "medium", timeStyle: "long" });
        const date = new Intl.DateTimeFormat(tag, { dateStyle: "medium" });
        for (const now of [Date.parse("2026-03-30T00:12:00Z"), Date.parse("2026-10-25T23:11:00Z"), Date.parse("2026-11-02T03:12:00Z")]) {
          for (const hours of [-745, -720, -696, -48, -25, -24, 24, 25, 48, 696, 720, 745]) {
            const ts = now + hours * hour;
            const days = (midnight(ts) - midnight(now)) / day;
            const expected = Math.abs(days) >= 30 ? date.format(ts) : relative.format(days, "day");
            const row = formatRelativeTime(iso(ts), locale, now, formats);
            assert.equal(row.relative, expected, [tz, hours, days].join("/"));
            assert.equal(row.exact, exact.format(ts));
          }
        }
      }
      process.env.TZ = "Europe/Paris";
      const times = ["2026-10-25T00:30:00Z", "2026-10-25T01:30:00Z"];
      const labels = times.map(t => formatRelativeTime(t, locale, Date.parse(t)).exact);
      assert.notEqual(labels[0], labels[1]);
    } finally {
      if (old === undefined) delete process.env.TZ;
      else process.env.TZ = old;
    }
  });

  test("Horloge " + locale + " · durées courtes, longues et secondes restantes", () => {
    for (const [seconds, french, english] of [
      [0, "0 s", "0s"], [1.9, "1 s", "1s"], [59, "59 s", "59s"], [60, "1 min 0 s", "1m 0s"],
      [3599, "59 min 59 s", "59m 59s"], [3600, "1 h", "1h"], [3661, "1 h 1 min 1 s", "1h 1m 1s"],
      [86400, "24 h", "24h"], [90009, "25 h 9 s", "25h 9s"],
    ]) assert.equal(formatDurationSeconds(seconds, locale), fr ? french : english);
  });
}
