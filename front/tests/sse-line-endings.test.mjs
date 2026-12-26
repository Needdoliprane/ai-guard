import assert from "node:assert/strict";
import { test } from "node:test";
import { createSseParser } from "../src/sse.ts";

function frames(wire, split) {
  const events = [];
  const parser = createSseParser(message => events.push(message));
  const decoder = new TextDecoder();
  parser.feed(decoder.decode(wire.subarray(0, split), { stream: true }));
  parser.feed("");
  parser.feed(decoder.decode(wire.subarray(split), { stream: true }));
  parser.feed(decoder.decode());
  return events;
}

for (const [label, eol] of [["LF", "\n"], ["CRLF", "\r\n"], ["CR", "\r"]]) {
  test(`deliver a complete ${label} batch and cursor without waiting for another chunk`, () => {
    const wire = new TextEncoder().encode([
      ": journal", "id: page-42", "event: human_audit", "data: été", "data: 🗂", "", "",
    ].join(eol));
    const expected = [{id: "page-42", event: "human_audit", data: "été\n🗂", retry: undefined}];
    for (let split = 0; split <= wire.length; split++) {
      assert.deepEqual(frames(wire, split), expected, `split at byte ${split}`);
    }
  });
}

test("a CRLF split between chunks must not create an empty line", () => {
  const messages = [];
  const parser = createSseParser(message => messages.push(message.data));
  parser.feed("data: first\r");
  parser.feed("");
  parser.feed("\ndata: second\r");
  assert.deepEqual(messages, []);
  parser.feed("\n\r");
  assert.deepEqual(messages, ["first\nsecond"]);
  parser.feed("\ndata: third\r\rdata: incomplete\r");
  assert.deepEqual(messages, ["first\nsecond", "third"]);
});
