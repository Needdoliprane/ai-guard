import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatCount, formatGroupedInteger, formatGibibytes, formatGibSeconds, formatPerSecond,
} from "../src/human-display.ts";

const MiB = 1048576n;
const GiB = 1024n * MiB;
const second = 1000000000n;
const cases = new Set([0n, 1n, 10n, 100n, 101n, 1000n, 5000000n, 10000001n]);
for (const point of [MiB, 100n * MiB, 103n * MiB, GiB, GiB / 10n, second, GiB * second / 10n, GiB * second,
  2n ** 53n, 2n ** 63n, 2n ** 64n, 2n ** 96n, 2n ** 127n]) {
  for (const distance of [-1n, 0n, 1n]) cases.add(point + distance);
}
for (const power of [1n, 2n, 10n, 1000n, 999999937n]) {
  for (const unit of [GiB, GiB * second]) {
    const boundary = power * unit;
    for (const step of [1n, 2n, 5n, 9n]) {
      const first = boundary + (step * unit + 9n) / 10n;
      cases.add(first - 1n);
      cases.add(first);
    }
  }
}
function decimal(n, places) {
  const digits = String(n).padStart(places + 1, "0");
  return digits.slice(0, -places) + "." + digits.slice(-places);
}
const forms = { fr: ["mesure", "mesures"], en: ["reading", "readings"] };
for (const locale of ["fr", "en"]) {
  const fr = locale === "fr";
  const tag = fr ? "fr-FR" : "en-US";
  const integer = new Intl.NumberFormat(tag);
  const fraction = new Intl.NumberFormat(tag, { maximumFractionDigits: 9 });
  const tenth = new Intl.NumberFormat(tag, {
    minimumFractionDigits: 1, maximumFractionDigits: 1, roundingMode: "trunc",
  });
  const binary = 5n ** 30n;
  const gib = fr ? " Gio" : " GiB";

  test("Mesures " + locale + " · nombres signés, unités et grands compteurs entiers", () => {
    for (const count of [-1001n, -2n, -1n, 0n, 1n, 2n, 1001n, 9007199254740993n, 18446744073709551615n]) {
      const singular = count === 1n || count === -1n || (fr && count === 0n);
      const wanted = integer.format(count) + " " + forms[locale][singular ? 0 : 1];
      assert.equal(formatCount(count, locale, forms), wanted);
      assert.equal(formatGroupedInteger(String(count), locale), integer.format(count));
      if (Number.isSafeInteger(Number(count))) assert.equal(formatCount(Number(count), locale, forms), wanted);
    }
  });

  test("Mesures " + locale + " · restitution des nanosecondes sans conversion flottante", () => {
    for (const ns of cases) {
      assert.equal(formatPerSecond(String(ns), locale), fraction.format(decimal(ns, 9)), String(ns));
    }
  });

  test("Mesures " + locale + " · octets et seuils des unités binaires", () => {
    for (const bytes of cases) {
      let expected;
      if (bytes > 0n && bytes < 107374183n) {
        expected = bytes % MiB === 0n ? integer.format(bytes / MiB) + (fr ? " Mio" : " MiB")
          : integer.format(bytes) + (fr ? " o" : " B");
      } else {
        expected = tenth.format(decimal(bytes * binary, 30)) + gib;
      }
      assert.equal(formatGibibytes(String(bytes), locale), expected, String(bytes));
    }
  });

  test("Mesures " + locale + " · produits de mémoire et de durée au dixième inférieur", () => {
    for (const byteNs of cases) {
      const expected = byteNs > 0n && byteNs < 107374182400000000n
        ? (fr ? "< 0,1 Gio·s" : "< 0.1 GiB·s")
        : tenth.format(decimal(byteNs * binary, 39)) + gib + "·s";
      assert.equal(formatGibSeconds(String(byteNs), locale), expected, String(byteNs));
    }
  });
}
console.log("Distinct quantities per conversion and locale", cases.size);
