#!/usr/bin/env node
// T-18 / H1: prove that the harness tests the cloud-cas.ts of a GIVEN app commit.
// Fetches ONLY that commit of the public app repository (git, no build, no dependencies), hashes src/lib/minijob/cloud-cas.ts of that commit
// and compares it with the copy the harness imports. Any mismatch, missing file or malformed SHA = exit 1, BEFORE any secret exists in the job.
// Network: github.com only (git fetch). No secrets are read or accepted.
// usage: node verify-app-cas.mjs --commit <40-hex SHA> --copy <path to the harness copy of cloud-cas.ts>
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const APP_REPO_URL = "https://github.com/Okean0807/mini-job-tracker.git";
export const APP_FILE = "src/lib/minijob/cloud-cas.ts";

/** Full lowercase 40-hex commit SHA only (no branch names, no abbreviations, no uppercase). */
export function isFullSha(value) {
  return typeof value === "string" && /^[0-9a-f]{40}$/.test(value);
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Pure verdict. `appBytes` = the file at the app commit (null when the file does not exist there), `copyBytes` = the harness copy.
 * @returns {{ok:boolean, reason:string, appSha:string|null, copySha:string}}
 */
export function compareCopy(appBytes, copyBytes) {
  const copySha = sha256Hex(copyBytes);
  if (appBytes === null) return { ok: false, reason: "file-not-found-at-app-commit", appSha: null, copySha };
  const appSha = sha256Hex(appBytes);
  return appSha === copySha
    ? { ok: true, reason: "identical", appSha, copySha }
    : { ok: false, reason: "hash-mismatch", appSha, copySha };
}

/** Fetches exactly one commit and returns the file's bytes at that commit (null if absent). Throws if the commit cannot be fetched. */
export function readAppFileAtCommit(commit, { repoUrl = APP_REPO_URL, file = APP_FILE } = {}) {
  if (!isFullSha(commit)) throw new Error("commit must be a full lowercase 40-hex SHA");
  const dir = mkdtempSync(join(tmpdir(), "mjc-h1-"));
  const git = (args, opts = {}) =>
    execFileSync("git", args, {
      cwd: dir,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1" },
      stdio: ["ignore", "pipe", "pipe"],
      ...opts,
    });
  try {
    git(["init", "-q", "."]);
    git(["remote", "add", "origin", repoUrl]);
    git(["fetch", "-q", "--depth=1", "origin", commit]);
    const head = git(["rev-parse", "FETCH_HEAD"]).toString().trim();
    if (head !== commit) throw new Error("fetched commit differs from the requested SHA");
    try {
      git(["cat-file", "-e", `FETCH_HEAD:${file}`]);
    } catch {
      return null;
    }
    return git(["show", `FETCH_HEAD:${file}`], { maxBuffer: 4 * 1024 * 1024 });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function summary(lines) {
  const text = lines.join("\n") + "\n";
  process.stdout.write(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
}

function main(argv) {
  const arg = (n) => {
    const i = argv.indexOf("--" + n);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const commit = arg("commit");
  const copyPath = arg("copy");
  if (!isFullSha(commit)) {
    summary(["### H1 app_commit check", "FAIL: app_commit is not a full lowercase 40-hex SHA."]);
    return 1;
  }
  if (!copyPath) {
    summary(["### H1 app_commit check", "FAIL: --copy missing."]);
    return 1;
  }
  let appBytes;
  try {
    appBytes = readAppFileAtCommit(commit);
  } catch (e) {
    summary(["### H1 app_commit check", `app_commit: ${commit}`, `FAIL: could not fetch that commit (${String(e?.message ?? e).slice(0, 120)}).`]);
    return 1;
  }
  const v = compareCopy(appBytes, readFileSync(copyPath));
  summary([
    "### H1 app_commit check",
    `app_commit: ${commit}`,
    `file: ${APP_FILE}`,
    `sha256 at app_commit: ${v.appSha ?? "(file not found at that commit)"}`,
    `sha256 of the harness copy: ${v.copySha}`,
    v.ok ? "H1 PASS: the harness copy is byte-identical to the app file at app_commit." : `H1 FAIL: ${v.reason}.`,
  ]);
  return v.ok ? 0 : 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) process.exit(main(process.argv.slice(2)));
