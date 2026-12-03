// End-to-end gateway test (offline): the real gateway-h4.mjs between a client and a LOCAL fake upstream (test-only overrides).
// Proves: drop-response happens exactly once, only for the armed write, the request IS delivered upstream, the fault header is not forwarded,
// disabled fault is ignored, and refused routes never reach the upstream. Needs openssl (as the sandbox does).
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const HOST = "aaaaaaaaaaaaaaaaaaaa.supabase.co";
let tmp, upstream, upstreamPort, seen = [];
const gateways = [];

function pki(dir) { execFileSync("bash", [path.join(here, "make-certs.sh"), HOST, dir], { stdio: "ignore" }); }

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mjc-gw-h4-"));
  pki(path.join(tmp, "up")); pki(path.join(tmp, "gw"));
  upstream = https.createServer({ key: fs.readFileSync(path.join(tmp, "up/leaf.key")), cert: fs.readFileSync(path.join(tmp, "up/leaf.crt")) }, (req, res) => {
    const chunks = []; req.on("data", (c) => chunks.push(c));
    req.on("end", () => { seen.push({ method: req.method, url: req.url, faultHeader: req.headers["x-mjc-fault"] ?? null }); res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify([{ updated_at: "x" }])); });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  upstreamPort = upstream.address().port;
});
after(() => { for (const g of gateways) g.kill(); upstream.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

async function startGateway(name, { fault }) {
  const sock = path.join(tmp, `${name}.sock`);
  const args = [path.join(here, "gateway-h4.mjs"), "--listen", sock, "--cert", path.join(tmp, "gw/leaf.crt"), "--key", path.join(tmp, "gw/leaf.key"), "--host", HOST, "--log", path.join(tmp, `${name}.log`),
    "--upstream-connect", `127.0.0.1:${upstreamPort}`, "--upstream-ca", path.join(tmp, "up/ca.crt")];
  if (fault) args.push("--allow-fault", "drop-response-once");
  const g = spawn(process.execPath, args, { env: { PATH: process.env.PATH, MJC_GATEWAY_TEST_MODE: "1" }, stdio: "ignore" });
  gateways.push(g);
  for (let i = 0; i < 50 && !fs.existsSync(sock); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(fs.existsSync(sock), "gateway socket");
  const ca = fs.readFileSync(path.join(tmp, "gw/ca.crt"));
  const call = (method, url, headers = {}) => new Promise((resolve) => {
    const r = https.request({ socketPath: sock, servername: HOST, method, path: url, headers: { host: HOST, ...headers }, ca, agent: false, timeout: 5000 }, (res) => { res.resume(); res.on("end", () => resolve({ status: res.statusCode, gw: res.headers["x-mjc-gateway"] ?? null })); res.on("error", (e) => resolve({ error: e.code ?? e.message })); });
    r.on("error", (e) => resolve({ error: e.code ?? e.message })); r.end(method === "GET" ? undefined : "{}");
  });
  return { call, log: () => fs.readFileSync(path.join(tmp, `${name}.log`), "utf8").trim().split("\n").map((l) => JSON.parse(l)) };
}

test("drop-response: delivered upstream, client gets no response, exactly once, header not forwarded", async () => {
  const g = await startGateway("g1", { fault: true });
  seen = [];
  const dropped = await g.call("PATCH", "/rest/v1/backups?user_id=eq.1", { "x-mjc-fault": "drop-response-once" });
  assert.ok(dropped.error, `client must see a broken connection, got ${JSON.stringify(dropped)}`);
  assert.equal(seen.length, 1, "the write reached the upstream");
  assert.equal(seen[0].faultHeader, null, "fault header is not forwarded");
  const second = await g.call("PATCH", "/rest/v1/backups?user_id=eq.1", { "x-mjc-fault": "drop-response-once" });
  assert.equal(second.status, 200, "second armed write is answered normally");
  assert.equal(seen.length, 2);
  const third = await g.call("PATCH", "/rest/v1/backups?user_id=eq.1");
  assert.equal(third.status, 200);
  const events = g.log();
  assert.equal(events.filter((e) => e.note === "response-dropped").length, 1);
  assert.ok(events.some((e) => e.note === "fault-ignored" && e.why === "budget-used"));
});

test("a fault header on a read or another route is ignored and the call is normal", async () => {
  const g = await startGateway("g2", { fault: true });
  seen = [];
  assert.equal((await g.call("GET", "/rest/v1/backups?user_id=eq.1", { "x-mjc-fault": "drop-response-once" })).status, 200);
  assert.equal((await g.call("POST", "/functions/v1/delete-account", { "x-mjc-fault": "drop-response-once" })).status, 200);
  assert.equal(seen.length, 2);
  // the budget is still unused: the first armed write is dropped
  assert.ok((await g.call("POST", "/rest/v1/backups", { "x-mjc-fault": "drop-response-once" })).error);
});

test("fault disabled (no --allow-fault): header ignored, answered normally", async () => {
  const g = await startGateway("g3", { fault: false });
  seen = [];
  const r = await g.call("PATCH", "/rest/v1/backups?user_id=eq.1", { "x-mjc-fault": "drop-response-once" });
  assert.equal(r.status, 200);
  assert.equal(seen.length, 1);
  assert.ok(g.log().some((e) => e.note === "fault-ignored" && e.why === "disabled"));
});

test("refused routes never reach the upstream", async () => {
  const g = await startGateway("g4", { fault: true });
  seen = [];
  for (const [m, u] of [["GET", "/storage/v1/object/list"], ["GET", "/functions/v1/other"], ["POST", "/auth/v1/signup"], ["GET", "/rest/v1/documents"], ["GET", "/functions/v1/delete-account"], ["PATCH", "/rest/v1/backups%2f..%2fx"]]) {
    const r = await g.call(m, u, { "x-mjc-fault": "drop-response-once" });
    assert.equal(r.gw, "blocked", `${m} ${u}`);
    assert.ok(r.status >= 400);
  }
  assert.equal(seen.length, 0);
  assert.equal((await g.call("POST", "/functions/v1/delete-account")).status, 200);
  assert.equal(seen.length, 1);
});
