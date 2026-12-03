// MJC egress gateway (H4 variant, T-29: policy-h4.mjs + one-shot drop-response fault). Terminates TLS for exactly one host name and forwards allow-listed requests to that same host over a fresh TLS
// connection (SNI and certificate verification pinned to the exact host). It never reads or logs headers or bodies.
// Usage: node gateway.mjs --listen <unix-socket-path> --cert leaf.crt --key leaf.key --host <ref>.supabase.co --log gateway.log
// Test-only overrides (--upstream-connect host:port, --upstream-ca file) are refused unless MJC_GATEWAY_TEST_MODE=1.
import https from "node:https";
import fs from "node:fs";
import tls from "node:tls";
import { assertAllowedHost, decide, faultRequest, makeDropBudget, FORWARD_REQ_HEADERS, FORWARD_RES_HEADERS } from "./policy-h4.mjs";

const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 ? process.argv[i + 1] : d; };
const HOST = assertAllowedHost(arg("host"));
const LISTEN = arg("listen"); const LOG = arg("log"); const MAX_BODY = 2 * 1024 * 1024; const MAX_RESP = 8 * 1024 * 1024;
const testMode = process.env.MJC_GATEWAY_TEST_MODE === "1";
const upConnect = arg("upstream-connect"); const upCa = arg("upstream-ca");
if ((upConnect || upCa) && !testMode) { console.error("gateway: upstream overrides are test-only"); process.exit(2); }
if (!LISTEN || !arg("cert") || !arg("key")) { console.error("gateway: --listen --cert --key required"); process.exit(2); }
// Fault injection is OFF unless the supervisor passes --allow-fault drop-response-once; even then only ONE write response is dropped.
const faultEnabled = arg("allow-fault") === "drop-response-once";
const dropBudget = makeDropBudget(1);
const [connHost, connPort] = upConnect ? [upConnect.split(":")[0], Number(upConnect.split(":")[1])] : [HOST, 443];
const ctx = { key: fs.readFileSync(arg("key")), cert: fs.readFileSync(arg("cert")), minVersion: "TLSv1.2" };
const tlsCtx = tls.createSecureContext({ key: ctx.key, cert: ctx.cert, minVersion: "TLSv1.2" });
const log = (o) => { if (LOG) fs.appendFileSync(LOG, JSON.stringify({ t: new Date().toISOString(), ...o }) + "\n"); };

function blocked(res, d) {
  const body = JSON.stringify({ error: "blocked by MJC egress gateway", reason: d.reason });
  res.writeHead(d.status, { "content-type": "application/json", "x-mjc-gateway": "blocked", connection: "close" }); res.end(body);
}

const server = https.createServer({
  minVersion: "TLSv1.2", // no default certificate: a client without the exact SNI cannot complete a handshake
  SNICallback: (servername, cb) => { // exact SNI only; no SNI or another name → handshake fails
    if (servername === HOST) cb(null, tlsCtx); else cb(new Error("sni-not-allowed"));
  },
}, (req, res) => {
  const d = decide({ method: req.method, url: req.url, hostHeader: req.headers.host }, HOST);
  if (!d.ok) { log({ method: req.method, path: String(req.url).split("?")[0].slice(0, 80), status: d.status, blocked: d.reason }); return blocked(res, d); }
  const fault = faultRequest(req.headers, d, req.method);
  const doDrop = faultEnabled && fault === "drop" && dropBudget.take();
  if (fault !== "none" && !doDrop) log({ method: req.method, path: d.pathname, note: "fault-ignored", why: faultEnabled ? (fault === "drop" ? "budget-used" : fault) : "disabled" });
  const headers = {};
  for (const h of FORWARD_REQ_HEADERS) if (req.headers[h] !== undefined) headers[h] = req.headers[h];
  headers.host = HOST; headers["accept-encoding"] = "identity";
  let size = 0; const chunks = []; let aborted = false;
  req.on("data", (c) => { size += c.length; if (size > MAX_BODY) { aborted = true; res.writeHead(413, { "x-mjc-gateway": "blocked" }); res.end(); req.destroy(); } else chunks.push(c); });
  req.on("end", () => {
    if (aborted) return;
    const body = Buffer.concat(chunks); if (body.length) headers["content-length"] = String(body.length);
    const up = https.request({ host: connHost, port: connPort, servername: HOST, method: req.method, path: d.pathname + (d.search ? "?" + d.search : ""), headers, rejectUnauthorized: true, ca: upCa ? fs.readFileSync(upCa) : undefined, timeout: 30000, agent: false }, (ur) => {
      const oh = {}; for (const h of FORWARD_RES_HEADERS) if (ur.headers[h] !== undefined) oh[h] = ur.headers[h];
      if (ur.statusCode >= 300 && ur.statusCode < 400) { log({ method: req.method, path: d.pathname, status: 502, route: d.route, note: "upstream-redirect-refused" }); return blocked(res, { status: 502, reason: "upstream-redirect" }); }
      if (doDrop) {
        // The request has been delivered and processed upstream; the response is read and discarded and the client connection is cut (no byte reaches the client).
        ur.resume();
        ur.on("end", () => { log({ method: req.method, path: d.pathname, status: ur.statusCode, route: d.route, note: "response-dropped" }); req.socket.destroy(); });
        return;
      }
      let n = 0; delete oh["content-length"]; oh.connection = "close"; res.writeHead(ur.statusCode, oh);
      ur.on("data", (c) => { n += c.length; if (n > MAX_RESP) { ur.destroy(); res.destroy(); } else res.write(c); });
      ur.on("end", () => { res.end(); log({ method: req.method, path: d.pathname, status: ur.statusCode, route: d.route }); });
    });
    up.on("timeout", () => up.destroy(new Error("upstream-timeout")));
    up.on("error", (e) => { log({ method: req.method, path: d.pathname, status: 502, route: d.route, error: String(e.code ?? e.message).slice(0, 40) }); if (!res.headersSent) blocked(res, { status: 502, reason: "upstream-error" }); else res.destroy(); });
    up.end(body);
  });
});
server.headersTimeout = 15000; server.requestTimeout = 60000; server.maxHeadersCount = 40;
try { fs.unlinkSync(LISTEN); } catch {}
server.listen(LISTEN, () => { fs.chmodSync(LISTEN, 0o666); log({ event: "listening", host: HOST }); });
for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => { server.close(); setTimeout(() => process.exit(0), 200); });
