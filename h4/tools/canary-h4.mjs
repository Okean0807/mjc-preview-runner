// Sandbox canary. Runs as the sandbox user WITHOUT any secret; the workflow aborts before the harness step if any check fails.
import net from "node:net"; import tls from "node:tls"; import dns from "node:dns"; import os from "node:os"; import fs from "node:fs"; import https from "node:https"; import dgram from "node:dgram";
const HOST = process.env.MJC_CANARY_HOST, RUNNER = process.env.MJC_CANARY_RUNNER, WORK = process.env.MJC_CANARY_WORK;
const results = []; const rec = (name, ok, detail = "") => results.push({ name, ok: !!ok, detail: String(detail).slice(0, 200) });
const tcp = (host, port, ms = 2500) => new Promise((res) => { const s = net.connect({ host, port }); const t = setTimeout(() => { s.destroy(); res({ connected: false, err: "timeout" }); }, ms); s.on("connect", () => { clearTimeout(t); s.destroy(); res({ connected: true }); }); s.on("error", (e) => { clearTimeout(t); res({ connected: false, err: e.code ?? e.message }); }); });
const req = (opts, body) => new Promise((res) => { const r = https.request({ host: "127.0.0.1", port: 443, servername: HOST, headers: { host: HOST }, rejectUnauthorized: true, timeout: 5000, agent: false, ...opts }, (m) => { let b = ""; m.on("data", (c) => (b += c)); m.on("end", () => res({ status: m.statusCode, gw: m.headers["x-mjc-gateway"], body: b.slice(0, 120) })); }); r.on("error", (e) => res({ error: e.code ?? e.message })); r.on("timeout", () => { r.destroy(); res({ error: "timeout" }); }); r.end(body); });

// 1 identity and privileges
rec("identity: not root, no_new_privs, empty capability sets", process.getuid() !== 0 && /NoNewPrivs:\s*1/.test(fs.readFileSync("/proc/self/status", "utf8")) && /CapEff:\s*0+$/m.test(fs.readFileSync("/proc/self/status", "utf8")) && /CapBnd:\s*0+$/m.test(fs.readFileSync("/proc/self/status", "utf8")), `uid=${process.getuid()}`);
// 2 network namespace: loopback only
const ifs = Object.keys(os.networkInterfaces());
rec("network namespace: only the loopback interface exists", ifs.length === 1 && ifs[0] === "lo", ifs.join(","));
// 3 raw egress impossible (IPv4/IPv6 TCP, UDP DNS, system resolver)
for (const [h, p] of [["1.1.1.1", 443], ["8.8.8.8", 443], ["9.9.9.9", 53], ["2606:4700:4700::1111", 443], ["169.254.169.254", 80]]) { const r = await tcp(h, p); rec(`raw TCP to ${h}:${p} fails`, !r.connected, r.err); }
await new Promise((res) => { const s = dgram.createSocket("udp4"); s.on("error", (e) => { rec("raw UDP to 1.1.1.1:53 fails", true, e.code); res(); }); s.send(Buffer.from("x"), 53, "1.1.1.1", (e) => { if (e) { rec("raw UDP to 1.1.1.1:53 fails", true, e.code); } else rec("raw UDP to 1.1.1.1:53 fails", false, "send accepted"); s.close(); res(); }); });
await new Promise((res) => dns.lookup("example.com", (e) => { rec("system resolver cannot resolve an arbitrary name", !!e, e?.code ?? "resolved"); res(); }));
await new Promise((res) => { const r = new dns.Resolver({ timeout: 1000, tries: 1 }); r.setServers(["1.1.1.1"]); r.resolve4("example.com", (e) => { rec("DNS to an external resolver fails", !!e, e?.code ?? "resolved"); res(); }); });
// 4 the Preview host name maps to loopback only
await new Promise((res) => dns.lookup(HOST, { all: true }, (e, a) => { rec("exact Preview host resolves to 127.0.0.1 only", !e && a.length >= 1 && a.every((x) => x.address === "127.0.0.1" || x.address === "::1"), e?.code ?? a.map((x) => x.address).join(",")); res(); }));
await new Promise((res) => dns.lookup("attacker-project.supabase.co", (e) => { rec("another supabase.co name does not resolve", !!e, e?.code ?? "resolved"); res(); }));
// 5 TLS: gateway certificate for exactly the host, issued by the throwaway CA, name-constrained
await new Promise((res) => { const s = tls.connect({ host: HOST, port: 443, servername: HOST }, () => { const c = s.getPeerCertificate(); rec("TLS to the host name validates against the throwaway CA only", s.authorized && /MJC egress CA/.test(c.issuer?.CN ?? "") && c.subjectaltname === `DNS:${HOST}`, `authorized=${s.authorized} san=${c.subjectaltname}`); s.destroy(); res(); }); s.on("error", (e) => { rec("TLS to the host name validates against the throwaway CA only", false, e.code ?? e.message); res(); }); });
for (const sni of ["attacker-project.supabase.co", "", "example.com"]) await new Promise((res) => { const o = { host: "127.0.0.1", port: 443, rejectUnauthorized: false }; if (sni) o.servername = sni; const s = tls.connect(o, () => { rec(`TLS with SNI "${sni}" is refused (no SNI fronting)`, false, "handshake completed"); s.destroy(); res(); }); s.on("error", (e) => { rec(`TLS with SNI "${sni}" is refused (no SNI fronting)`, true, e.code ?? e.message); res(); }); setTimeout(() => { s.destroy(); res(); }, 3000); });
// 6 gateway policy (all answered locally by the gateway, none is forwarded upstream)
const blockedCases = [
  ["GET", "/auth/v1/health"], ["GET", "/auth/v1/admin/users"], ["POST", "/auth/v1/signup"], ["POST", "/auth/v1/user"], ["GET", "/auth/v1/token"], ["POST", "/functions/v1/other"], ["GET", "/functions/v1/delete-account"], ["POST", "/functions/v1/delete-account?x=1"], ["GET", "/rest/v1/documents"], ["GET", "/rest/v1/"], ["POST", "/rest/v1/rpc/consume_ai_rate_limit"],
  ["GET", "/storage/v1/object/list"], ["GET", "/realtime/v1/websocket"], ["GET", "/rest/v1/backups%2f..%2fdocuments"], ["GET", "/rest/v1/backups/../documents"], ["OPTIONS", "/rest/v1/backups"], ["PUT", "/rest/v1/backups"], ["POST", "/auth/v1/token?grant_type=id_token"], ["GET", "//evil.example/rest/v1/backups"],
];
for (const [method, path] of blockedCases) { const r = await req({ method, path }); rec(`policy blocks ${method} ${path}`, r.gw === "blocked" && r.status >= 400, `${r.status ?? r.error}`); }
{ const r = await req({ method: "GET", path: "/rest/v1/backups", headers: { host: "attacker-project.supabase.co" } }); rec("policy blocks a foreign Host header", r.gw === "blocked" && r.status === 421, `${r.status ?? r.error}`); }
// 7 filesystem and process view
const cannot = (fn) => { try { fn(); return false; } catch (e) { return ["EACCES", "EROFS", "EPERM", "ENOENT"].includes(e.code); } };
rec("cannot write to /etc, /usr, the runner copy, the PKI dir", [() => fs.writeFileSync("/etc/mjc-canary", "x"), () => fs.writeFileSync("/usr/mjc-canary", "x"), () => fs.writeFileSync(`${RUNNER}/mjc-canary`, "x"), () => fs.writeFileSync(`${WORK}/pki/mjc-canary`, "x")].every(cannot));
rec("cannot read the gateway private key", cannot(() => fs.readFileSync(`${WORK}/pki/leaf.key`)));
rec("/home is masked (empty)", (() => { try { return fs.readdirSync("/home").length === 0; } catch { return true; } })());
rec("private PID namespace (few processes visible)", fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d)).length <= 12, `${fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d)).length}`);
rec("the only writable place is the out directory", (() => { try { fs.writeFileSync(`${WORK}/out/tmp/.canary`, "x"); fs.unlinkSync(`${WORK}/out/tmp/.canary`); return true; } catch { return false; } })());
// 8 environment hygiene (no secret-looking variable is present in canary mode)
const bad = Object.keys(process.env).filter((k) => /(PASSWORD|SECRET|TOKEN|KEY|MJC_A_|MJC_B_|GITHUB|SUPABASE)/i.test(k) && k !== "NODE_EXTRA_CA_CERTS");
rec("no secret-like environment variable", bad.length === 0, bad.join(","));
const failed = results.filter((r) => !r.ok);
console.log(JSON.stringify({ canary: failed.length === 0 ? "PASS" : "FAIL", total: results.length, failed: failed.length, results }, null, 1));
process.exit(failed.length === 0 ? 0 : 1);
