// Offline tests for H1 (no network): pure verdicts plus the real git path against a LOCAL repository.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { APP_FILE, compareCopy, isFullSha, readAppFileAtCommit, sha256Hex } from "./verify-app-cas.mjs";

const GOOD = Buffer.from("export const x = 1;\n");

test("SHA format: only full lowercase 40-hex is accepted", () => {
  assert.equal(isFullSha("6dbb531f9707ac56abdb8b825473a582fad1b3a8"), true);
  for (const bad of ["6dbb531", "main", "", "6DBB531F9707AC56ABDB8B825473A582FAD1B3A8", "6dbb531f9707ac56abdb8b825473a582fad1b3a", "6dbb531f9707ac56abdb8b825473a582fad1b3a8a", "zdbb531f9707ac56abdb8b825473a582fad1b3a8", null, undefined, 5]) {
    assert.equal(isFullSha(bad), false, String(bad));
  }
});

test("hash match -> ok; mismatch -> fail with both hashes; missing file -> fail", () => {
  const same = compareCopy(GOOD, GOOD);
  assert.deepEqual([same.ok, same.reason, same.appSha === same.copySha], [true, "identical", true]);
  const diff = compareCopy(Buffer.from("export const x = 2;\n"), GOOD);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "hash-mismatch");
  assert.notEqual(diff.appSha, diff.copySha);
  assert.equal(diff.copySha, sha256Hex(GOOD));
  const missing = compareCopy(null, GOOD);
  assert.deepEqual([missing.ok, missing.reason, missing.appSha], [false, "file-not-found-at-app-commit", null]);
});

test("real git path against a local repository: reads the file at a commit, null when absent, refuses a malformed SHA", () => {
  const dir = mkdtempSync(join(tmpdir(), "mjc-h1-test-"));
  try {
    const g = (...a) => execFileSync("git", a, { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, HOME: dir, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.test", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.test" } }).trim();
    g("init", "-q", ".");
    writeFileSync(join(dir, "README"), "no app file yet\n");
    g("add", ".");
    g("commit", "-q", "-m", "before");
    const before = g("rev-parse", "HEAD");
    mkdirSync(join(dir, "src/lib/minijob"), { recursive: true });
    writeFileSync(join(dir, APP_FILE), GOOD);
    g("add", ".");
    g("commit", "-q", "-m", "with file");
    const withFile = g("rev-parse", "HEAD");
    const opts = { repoUrl: dir };
    // file:// style local fetch of a bare SHA needs uploadpack.allowAnySHA1InWant on the source
    g("config", "uploadpack.allowAnySHA1InWant", "true");
    assert.deepEqual(readAppFileAtCommit(withFile, opts), GOOD);
    assert.equal(readAppFileAtCommit(before, opts), null);
    assert.throws(() => readAppFileAtCommit("main", opts), /40-hex/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
