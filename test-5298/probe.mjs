// Harness stand-in for the transport tests: reports (hashes only) what its own environment/argv/fds contain, then lingers so that
// an external observer can sample /proc. It never prints a secret value.
import fs from "node:fs"; import crypto from "node:crypto";
const NAMES = ["MJC_A_EMAIL", "MJC_A_PASSWORD", "MJC_B_EMAIL", "MJC_B_PASSWORD", "MJC_PREVIEW_KEY"];
const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");
const vals = NAMES.map((n) => process.env[n]).filter(Boolean);
const cmd = fs.readFileSync("/proc/self/cmdline", "latin1");
const fds = fs.readdirSync("/proc/self/fd").map((f) => { try { return fs.readlinkSync(`/proc/self/fd/${f}`); } catch { return "?"; } });
const out = {
  env_sha256: Object.fromEntries(NAMES.map((n) => [n, process.env[n] === undefined ? null : sha(process.env[n])])),
  extra_env_names: Object.keys(process.env).filter((k) => !NAMES.includes(k)).sort(),
  own_cmdline_contains_secret: vals.some((v) => cmd.includes(v)),
  fd_targets: fds.filter((t) => t.startsWith("pipe:") || t.startsWith("socket:")),
  uid: process.getuid(), pid: process.pid,
};
fs.writeFileSync(`${process.env.TMPDIR}/probe-ran`, "1");
console.log(JSON.stringify(out));
await new Promise((r) => setTimeout(r, Number(process.argv[2] ?? 1500)));
