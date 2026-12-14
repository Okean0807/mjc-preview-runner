#!/usr/bin/env node
// T-29 / H4: build the Node bundle of the REAL app code (cloud.ts + store.ts + supabase client + account-delete) from ONE app commit.
// Runs without any secret. Network: github.com (git fetch of that commit) and the package registry named by the app's bun.lock (bun install).
//   * exact commit only (full lowercase 40-hex SHA), fetched with git; the fetched commit is compared with the request;
//   * bun install --frozen-lockfile --ignore-scripts (no lifecycle scripts, no lockfile change allowed);
//   * bun build --target=node, import.meta.env replaced by a runtime object (globalThis.__MJC_VITE_ENV__), so no key or URL is baked in;
//   * output: <out>/cloud.bundle.mjs, <out>/manifest.json; sha256 of the bundle and of the entry file go to stdout and the step summary.
// usage: node h4-build.mjs --commit <sha> --out <dir> [--entry <path to h4/app-entry.ts>] [--expect-sha256 <hex>]
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const APP_REPO_URL = "https://github.com/Okean0807/mini-job-tracker.git";
export const ENTRY_NAME = "__mjc_h4_entry.ts";
export const BUN_DEFINE = "import.meta.env=globalThis.__MJC_VITE_ENV__";

export const isFullSha = (v) => typeof v === "string" && /^[0-9a-f]{40}$/.test(v);
export const isHex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
export const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Static capability probe over the bundle text: which app features (added in later tasks) are present. Heuristic: names, not behaviour. */
export function capabilityProbe(bundleText) {
  return {
    settlePendingWrite: /\bfunction settlePendingWrite\b/.test(bundleText), // T-28 (R6)
    accountGone: /\bclass AccountGoneError\b/.test(bundleText), // T-20 (R5)
    cloudE2E: /\bfunction grantCloudConsent\b/.test(bundleText) && /\bfunction setupCloudVault\b/.test(bundleText), // v1.1 (T-45)
  };
}

/** What each scenario needs from the bundle; used to mark "expected FAIL on this commit" statically (no run, no secrets). */
export function expectedOutcomes(probe) {
  return {
    "H4-1": "expected PASS or FAIL decided by the run (no capability gate)",
    "H4-2": "expected PASS or FAIL decided by the run (no capability gate)",
    "H4-3": probe.settlePendingWrite ? "capability present (settlePendingWrite): PASS expected" : "EXPECTED FAIL on this commit: settlePendingWrite (T-28) is absent, a dropped response ends in a false conflict",
    "H4-4": probe.accountGone ? "capability present (AccountGoneError): PASS expected" : "EXPECTED FAIL on this commit: AccountGoneError (T-20) is absent, no account-gone latch",
  };
}

/** Pure verdict for the hash hand-over between the jobs. */
export function verifyBundleHash(bytes, expected) {
  if (!isHex64(expected)) return { ok: false, reason: "expected hash is not 64 lowercase hex" };
  const actual = sha256Hex(bytes);
  return actual === expected ? { ok: true, reason: "identical", actual } : { ok: false, reason: "bundle hash differs from the one produced by the secret-free job", actual };
}

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024, ...opts });
}

export function build({ commit, out, entry, repoUrl = APP_REPO_URL, env = process.env }) {
  if (!isFullSha(commit)) throw new Error("commit must be a full lowercase 40-hex SHA");
  const work = mkdtempSync(join(tmpdir(), "mjc-h4-build-"));
  const cleanEnv = { PATH: env.PATH ?? "/usr/bin:/bin", HOME: work, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1", CI: "1" };
  try {
    const checkout = join(work, "app");
    mkdirSync(checkout);
    const git = (args) => run("git", args, { cwd: checkout, env: cleanEnv });
    git(["init", "-q", "."]);
    git(["remote", "add", "origin", repoUrl]);
    git(["fetch", "-q", "--depth=1", "origin", commit]);
    if (git(["rev-parse", "FETCH_HEAD"]).toString().trim() !== commit) throw new Error("fetched commit differs from the requested SHA");
    git(["checkout", "-q", "FETCH_HEAD"]);
    if (!existsSync(join(checkout, "bun.lock"))) throw new Error("bun.lock missing at app_commit");
    run("bun", ["install", "--frozen-lockfile", "--ignore-scripts", "--no-progress"], { cwd: checkout, env: cleanEnv });
    const entryBytes = readFileSync(entry);
    writeFileSync(join(checkout, "src", ENTRY_NAME), entryBytes);
    mkdirSync(out, { recursive: true });
    const outFile = join(resolve(out), "cloud.bundle.mjs");
    run("bun", ["build", join("src", ENTRY_NAME), "--target=node", "--format=esm", "--define", BUN_DEFINE, "--outfile", outFile], { cwd: checkout, env: cleanEnv });
    const bundle = readFileSync(outFile);
    const probe = capabilityProbe(bundle.toString("utf8"));
    const manifest = {
      app_commit: commit,
      bundle_sha256: sha256Hex(bundle),
      entry_sha256: sha256Hex(entryBytes),
      bundle_bytes: bundle.length,
      bun_version: run("bun", ["--version"], { env: cleanEnv }).toString().trim(),
      lockfile_sha256: sha256Hex(readFileSync(join(checkout, "bun.lock"))),
      capabilities: probe,
      scenarios: expectedOutcomes(probe),
    };
    writeFileSync(join(resolve(out), "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
    return manifest;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

export function summaryLines(m, label = "H4 bundle") {
  return [
    `### ${label}`,
    `app_commit: ${m.app_commit}`,
    `bundle sha256: ${m.bundle_sha256} (${m.bundle_bytes} bytes)`,
    `entry sha256: ${m.entry_sha256}`,
    `bun.lock sha256: ${m.lockfile_sha256}; bun ${m.bun_version}`,
    `capabilities in bundle: settlePendingWrite=${m.capabilities.settlePendingWrite} (T-28), AccountGoneError=${m.capabilities.accountGone} (T-20), cloudE2E=${m.capabilities.cloudE2E} (v1.1)`,
    ...Object.entries(m.scenarios).map(([k, v]) => `${k}: ${v}`),
  ];
}

function arg(name) { const i = process.argv.indexOf("--" + name); return i > 0 ? process.argv[i + 1] : undefined; }

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const here = dirname(fileURLToPath(import.meta.url));
  const commit = arg("commit"), out = arg("out"), expect = arg("expect-sha256");
  const entry = arg("entry") ?? join(here, "..", "h4", "app-entry.ts");
  if (!commit || !out) { console.error("usage: node h4-build.mjs --commit <sha> --out <dir> [--entry file] [--expect-sha256 hex]"); process.exit(64); }
  let m;
  try { m = build({ commit, out, entry }); } catch (e) { console.error("H4 build FAILED: " + String(e.message).split("\n")[0]); process.exit(1); }
  const lines = summaryLines(m, expect ? "H4 bundle (rebuilt in the secrets job)" : "H4 bundle");
  if (expect) {
    const v = verifyBundleHash(readFileSync(join(resolve(out), "cloud.bundle.mjs")), expect);
    lines.push(`hash hand-over: ${v.ok ? "IDENTICAL to the secret-free job" : "MISMATCH - " + v.reason}`);
    process.stdout.write(lines.join("\n") + "\n");
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
    process.exit(v.ok ? 0 : 1);
  }
  process.stdout.write(lines.join("\n") + "\n");
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
  process.stdout.write(`::bundle_sha256=${m.bundle_sha256}\n`);
}
