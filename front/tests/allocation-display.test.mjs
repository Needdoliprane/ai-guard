import assert from "node:assert/strict";
import { test } from "node:test";
import { formatGibibytes, formatGibSeconds, formatPerSecond } from "../src/human-display.ts";

test("nonzero allocations remain distinct from zero in French and English", () => {
  for (const lang of ["fr", "en"]) {
    assert.equal(formatPerSecond("0", lang), "0");
    assert.equal(formatPerSecond("5000000", lang), lang === "fr" ? "0,005" : "0.005", "FIAB-1176 / T5-16: preserve leading fractional zeros");
    assert.equal(formatPerSecond("500000000", lang), lang === "fr" ? "0,5" : "0.5");
    assert.equal(formatGibibytes("67108864", lang), lang === "fr" ? "64 Mio" : "64 MiB");
    assert.equal(formatGibSeconds("33554432000000000", lang), lang === "fr" ? "< 0,1 Gio·s" : "< 0.1 GiB·s");
  }
  assert.equal(formatPerSecond("9007199254740993", "en"), "9,007,199.254740993");
  assert.equal(formatGibSeconds("107374182400000000", "en"), "0.1 GiB·s");
  assert.equal(formatGibibytes("1", "fr"), "1 o");
});
