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
  for (const n of [1234, 1234n]) {
    assert.equal(formatCount(n, "fr", forms), "1\u202f234 agents", "FIAB-1272 / M6-05: French grouping");
    assert.equal(formatCount(n, "en", forms), "1,234 agents");
  }
  const above = 9_007_199_254_740_993n;
  assert.equal(formatCount(above, "en", forms), "9,007,199,254,740,993 agents", "FIAB-1272 / M6-05: exact bigint");
  assert.equal(formatCount(above, "fr", forms), "9\u202f007\u202f199\u202f254\u202f740\u202f993 agents");
});
