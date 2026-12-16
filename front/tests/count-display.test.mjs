import assert from "node:assert/strict";
import { test } from "node:test";
import { formatCount } from "../src/human-display.ts";

test("integer counts use the same English and French forms for bigint and number", () => {
  const forms = { fr: ["agent", "agents"], en: ["agent", "agents"] };
  for (const count of [0, 1, 2]) {
    for (const lang of ["fr", "en"]) {
      assert.equal(formatCount(BigInt(count), lang, forms), formatCount(count, lang, forms));
    }
  }
  assert.equal(formatCount(1n, "en", forms), "1 agent");
});
