import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanContractError } from "../src/human-model.ts";
import { persistentSessionUrls } from "../src/persistent-sessions-model.ts";

const pages = persistentSessionUrls.pages;
const base = "/api/v1/human/persistent-sessions/pages";

test("the session page keeps either explicit zero and leaves omitted limits to the service", () => {
  assert.equal(pages(), base);
  assert.equal(pages({ activeLimit: 0 }), base + "?active_limit=0");
  assert.equal(pages({ historyLimit: 0 }), base + "?history_limit=0");
  assert.equal(pages({ activeLimit: 0, historyLimit: 200 }), base + "?active_limit=0&history_limit=200");
  assert.equal(pages({ activeLimit: 1, historyLimit: 0 }), base + "?active_limit=1&history_limit=0");
});

test("persistent page requests agree with PersistentSessionPageRequestV2::validate", () => {
  assert.throws(() => pages({ activeLimit: 0, historyLimit: 0 }), HumanContractError);
  for (const limit of [-1, 0.5, 201]) {
    assert.throws(() => pages({ activeLimit: limit, historyLimit: 1 }), HumanContractError);
    assert.throws(() => pages({ activeLimit: 1, historyLimit: limit }), HumanContractError);
  }
});
