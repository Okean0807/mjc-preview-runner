// Offline dry run of the H4 series against the in-process fake (fake-supabase.mjs): proves the scenario plumbing, the browser stub and
// the bundle's wiring WITHOUT any secret and WITHOUT a network. It says nothing about the real server.
// usage: node h4-dryrun.mjs <bundle path>   (exit 0 = all four scenarios behaved as designed against the fake)
import { readFileSync } from "node:fs";
import { startFakeSupabase } from "./fake-supabase.mjs";
import { runH4 } from "./h4-run.mjs";

const bundle = process.argv[2];
if (!bundle) { console.error("usage: node h4-dryrun.mjs <bundle>"); process.exit(64); }
const bundleText = readFileSync(bundle, "utf8");
const enforceV11 = /\bfunction grantCloudConsent\b/.test(bundleText) && /\bfunction setupCloudVault\b/.test(bundleText);
const users = { "dry-a@example.test": "dry-pass-a-0000", "dry-b@example.test": "dry-pass-b-0000" };
const fake = await startFakeSupabase({ users, enforceV11 });
const env = { MJC_A_EMAIL: "dry-a@example.test", MJC_A_PASSWORD: "dry-pass-a-0000", MJC_B_EMAIL: "dry-b@example.test", MJC_B_PASSWORD: "dry-pass-b-0000", MJC_PREVIEW_KEY: "sb_publishable_dryrun_0000000000", MJC_PREVIEW_URL: fake.url };
let code = 1;
try {
  const out = await runH4({ env, bundlePath: bundle });
  code = out.summary.failed === 0 && out.summary.passed === 4 ? 0 : 1;
} finally {
  await fake.close();
}
process.exit(code);
