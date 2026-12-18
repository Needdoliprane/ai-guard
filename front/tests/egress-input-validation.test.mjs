import assert from "node:assert/strict";
import { test } from "node:test";
import { validateEgressTargetInput, validateEgressPortInput } from "../src/egress-input-validation.ts";

test("validateEgressTargetInput accepts clean FQDNs, IPv4, IPv6, and valid CIDRs", () => {
  for (const host of [
    "api.github.com",
    "registry.npmjs.org",
    "1.1.1.1",
    "169.254.169.254",
    "10.0.0.0/8",
    "192.168.1.0/24",
    "2001:db8::1",
    "[2001:db8::1]",
    "2001:db8::/32",
  ]) {
    const res = validateEgressTargetInput(host, "fr");
    assert.equal(res.valid, true, `expected ${host} to be valid, got ${res.valid ? "" : res.message}`);
  }
});

test("validateEgressTargetInput rejects empty, whitespace, XSS/HTML, malformed CIDR, and bad IPv4 octets", () => {
  const invalidCases = [
    "",
    "   ",
    "999.999.0.1",
    "999.999.0.1/24",
    "10.0.0.1/33",
    "10.0.0.1/-1",
    "10.0.0.1/abc",
    "bad host with spaces.com",
    "<script>alert(1)</script>",
    "example.com;rm -rf /",
    "https://api.github.com/path",
    "-leading-dash.example.com",
    "trailing-dash-.example.com",
    "a".repeat(260),
  ];
  for (const input of invalidCases) {
    const fr = validateEgressTargetInput(input, "fr");
    const en = validateEgressTargetInput(input, "en");
    assert.equal(fr.valid, false, `expected ${JSON.stringify(input)} to fail in FR`);
    assert.equal(en.valid, false, `expected ${JSON.stringify(input)} to fail in EN`);
    assert.ok(fr.message.length > 8, "actionable FR error message");
    assert.ok(en.message.length > 8, "actionable EN error message");
  }
});

test("validateEgressPortInput accepts 1..65535 and rejects 0, negatives, >65535, and non-integers", () => {
  for (const ok of ["1", "80", "443", "8443", "65535"]) {
    assert.equal(validateEgressPortInput(ok, "fr").valid, true);
  }
  for (const bad of ["", "0", "-1", "65536", "70000", "443.5", "abc"]) {
    const res = validateEgressPortInput(bad, "fr");
    assert.equal(res.valid, false, `expected port ${JSON.stringify(bad)} to be invalid`);
  }
});
