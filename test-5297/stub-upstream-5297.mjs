// TEST-ONLY stand-in (5.29.7: the marker is identified by its SHA-256 only, so no marker value is ever stored) for the Preview endpoints (local rehearsal of the gateway; never part of the real run).
// Answers just enough of /auth/v1/token, /auth/v1/logout and /rest/v1/backups for client-compatibility checks and records what it receives.
import https from "node:https"; import fs from "node:fs"; import crypto from "node:crypto";
const arg = (n) => { const i = process.argv.indexOf("--" + n); return process.argv[i + 1]; };
const HOST = arg("host"), PORT = Number(arg("port")), REC = arg("record"), MARK_SHA = arg("mark-sha256") ?? "";
const bodyHasMark = (b) => { try { const p = JSON.parse(b).password; return typeof p === "string" && crypto.createHash("sha256").update(p).digest("hex") === MARK_SHA; } catch { return false; } };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const rec = (o) => fs.appendFileSync(REC, JSON.stringify(o) + "\n");
https.createServer({ key: fs.readFileSync(arg("key")), cert: fs.readFileSync(arg("cert")) }, (req, res) => {
  const chunks = []; req.on("data", (c) => chunks.push(c)); req.on("end", () => {
    const body = Buffer.concat(chunks).toString("utf8"); const path = req.url.split("?")[0];
    rec({ method: req.method, path, host: req.headers.host, bodyBytes: body.length, bodyContainsMark: MARK_SHA !== "" && bodyHasMark(body), hasAuthorization: !!req.headers.authorization, hasCookie: !!req.headers.cookie, headerNames: Object.keys(req.headers).sort() });
    const json = (s, o) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
    if (path === "/auth/v1/token" && req.method === "POST") {
      const now = Math.floor(Date.now() / 1000); const id = crypto.randomUUID();
      const jwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ iss: `https://${HOST}/auth/v1`, sub: id, role: "authenticated", aud: "authenticated", exp: now + 3600, iat: now })}.stub-signature`;
      return json(200, { access_token: jwt, token_type: "bearer", expires_in: 3600, expires_at: now + 3600, refresh_token: "stub-refresh", user: { id, aud: "authenticated", role: "authenticated", email: "stub-user@example.test", app_metadata: { provider: "email" }, user_metadata: {}, created_at: new Date().toISOString() } });
    }
    if (path === "/auth/v1/logout") { res.writeHead(204); return res.end(); }
    if (path === "/rest/v1/backups") return req.method === "POST" ? json(201, [{ updated_at: new Date().toISOString() }]) : json(200, []);
    json(404, { message: "stub: not found" });
  });
}).listen(PORT, "127.0.0.1");
