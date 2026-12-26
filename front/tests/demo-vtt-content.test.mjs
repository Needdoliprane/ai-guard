import assert from "node:assert/strict";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import { readFileSync } from "node:fs";

// Exercise the text conversions without invoking either script's media runner.
function readConverter(file, start, end, symbol) {
  const script = readFileSync(new URL("../e2e/demos/" + file, import.meta.url), "utf8");
  const a = script.indexOf(start), b = script.indexOf(end, a);
  assert.ok(a >= 0 && b > a, file);
  return compileFunction(script.slice(a, b) + "\nreturn " + symbol)();
}
const converters = [
  ["index", readConverter("generate-index.mjs","const toVtt =", "const vttPath =", "toVtt")],
  ["showcase", readConverter("generate-showcase.mjs","function srtToVtt(","function escapeHtml(", "srtToVtt")],
];
for (const [kind, convert] of converters) {
  for (const [name, line] of [["LF", "\n"],["CRLF", "\r\n"]]) {
    test(`${kind} translates only the timing separator in ${name} captions`, () => {
      const blocks = [
        "1", "00:00:00,000 --> 00:00:03,250", "Traitement en 00:00:01,245", "",
        "2", "00:00:03,500 --> 00:00:08,995", "00:12:34,567 sur la ligne de temps", "",
      ];
      const expected = [...blocks];
      expected[1] = "00:00:00.000 --> 00:00:03.250";
      expected[5] = "00:00:03.500 --> 00:00:08.995";
      assert.equal(convert(blocks.join(line)), "WEBVTT\n\n"+expected.join(line));
    });
    test(`${kind} preserves plain ${name} caption content`, () => {
      assert.equal(convert(["1", "00:00:05,000 --> 00:00:07,100", "Café et école"].join(line)),
        "WEBVTT\n\n" + ["1","00:00:05.000 --> 00:00:07.100","Café et école"].join(line));
    });
  }
}
