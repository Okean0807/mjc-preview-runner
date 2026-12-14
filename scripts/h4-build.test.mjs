// Offline tests for the pure parts of h4-build.mjs (no network, no bun).
import test from "node:test";
import assert from "node:assert/strict";
import { isFullSha, isHex64, sha256Hex, capabilityProbe, expectedOutcomes, verifyBundleHash, BUN_DEFINE } from "./h4-build.mjs";

test("commit must be a full lowercase 40-hex SHA", () => {
  assert.equal(isFullSha("4fa4e0bd823d881bb3c72ea65d7effce5d9a6f93"), true);
  for (const bad of ["4fa4e0b", "main", "", "4FA4E0BD823D881BB3C72EA65D7EFFCE5D9A6F93", "4fa4e0bd823d881bb3c72ea65d7effce5d9a6f9", "4fa4e0bd823d881bb3c72ea65d7effce5d9a6f93x", null, 5]) assert.equal(isFullSha(bad), false, String(bad));
});

test("hash hand-over: identical passes, any difference or malformed expectation fails", () => {
  const bytes = Buffer.from("bundle");
  const h = sha256Hex(bytes);
  assert.equal(verifyBundleHash(bytes, h).ok, true);
  assert.equal(verifyBundleHash(Buffer.from("bundlE"), h).ok, false);
  assert.equal(verifyBundleHash(bytes, h.toUpperCase()).ok, false);
  assert.equal(verifyBundleHash(bytes, "abc").ok, false);
  assert.equal(isHex64(h), true);
});

test("capability probe finds the later features by declaration, not by mention", () => {
  const withBoth = "class AccountGoneError extends Error {}\nfunction settlePendingWrite(remote) {}\n";
  assert.deepEqual(capabilityProbe(withBoth), { settlePendingWrite: true, accountGone: true, cloudE2E: false });
  const withV11 = withBoth + "function grantCloudConsent() {}\nfunction setupCloudVault() {}\n";
  assert.deepEqual(capabilityProbe(withV11), { settlePendingWrite: true, accountGone: true, cloudE2E: true });
  assert.deepEqual(capabilityProbe("// settlePendingWrite AccountGoneError grantCloudConsent setupCloudVault\n"), { settlePendingWrite: false, accountGone: false, cloudE2E: false });
  assert.deepEqual(capabilityProbe(""), { settlePendingWrite: false, accountGone: false, cloudE2E: false });
});

test("expected outcomes mark H4-3 / H4-4 as EXPECTED FAIL when the capability is absent", () => {
  const none = expectedOutcomes({ settlePendingWrite: false, accountGone: false });
  assert.match(none["H4-3"], /^EXPECTED FAIL/);
  assert.match(none["H4-4"], /^EXPECTED FAIL/);
  const all = expectedOutcomes({ settlePendingWrite: true, accountGone: true });
  assert.match(all["H4-3"], /PASS expected/);
  assert.match(all["H4-4"], /PASS expected/);
});

test("import.meta.env is replaced by a runtime object (no key or URL baked into the bundle)", () => {
  assert.equal(BUN_DEFINE, "import.meta.env=globalThis.__MJC_VITE_ENV__");
});
