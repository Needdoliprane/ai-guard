import assert from "node:assert/strict";
import { test } from "node:test";
import { createSseParser } from "../src/sse.ts";

function check(label, lines, data, fields = {}, separator = "\n") {
  const wire = new TextEncoder().encode([...lines, "", ""].join(separator));
  test(`SSE ${label}, ${wire.length - 1} splits`, () => {
    const expected = [{ data, event: "message", id: "", retry: undefined, ...fields }];
    const receive = chunks => {
      const actual = [];
      const parser = createSseParser(message => actual.push(message), 64);
      const decoder = new TextDecoder();
      for (const chunk of chunks) parser.feed(decoder.decode(chunk, { stream: true }));
      parser.feed(decoder.decode());
      assert.deepEqual(actual, expected);
    };
    assert.ok(Buffer.byteLength(data) <= 64);
    receive([wire]);
    const failures = [];
    for (let split = 1; split < wire.length; split++) {
      try {
        receive([wire.subarray(0, split), wire.subarray(split)]);
      } catch (error) {
        failures.push([split, error.message]);
      }
    }
    console.log(label, "splits", wire.length - 1, "mismatches", failures.length);
    assert.deepEqual(failures, [], "every split must deliver identical fields");
    receive(Array.from(wire, (_, i) => wire.subarray(i, i + 1)));
  });
}

const x = "x".repeat(63);
for (const prefix of ["data:", "data: "]) {
  for (const values of [["x".repeat(58)], [x], ["a".repeat(59), "bbbb"], [x, ""], ["x".repeat(60), "é"]]) {
    check(`prefix ${prefix.length}, lengths ${values.map(v => v.length)}`,
      values.map(value => prefix + value), values.join("\n"));
  }
}
check("id after data", ["data: " + x, "id: 42"], x, { id: "42" });
check("event after data", ["data: " + x, "event: update"], x, { event: "update" });
for (const end of ["\n", "\r\n"]) {
  const suffix = end.length === 2 ? "CRLF" : "LF";
  const data = "🗂".repeat(16);
  check("ordered " + suffix, ["id: 42", "event: update", "data: " + x], x,
    { id: "42", event: "update" }, end);
  check("metadata " + suffix, ["data: " + x + "a", ": note", "retry: 1500", "id: 31", "event: lot"],
    x + "a", { id: "31", retry: 1500, event: "lot" }, end);
  check("utf8 " + suffix, ["data: " + data, "event: envoyé"], data, { event: "envoyé" }, end);
  check("interleaved " + suffix, ["data: " + x, "id: 7", "data:", "event: reçu"],
    x + "\n", { id: "7", event: "reçu" }, end);
}
