// TEST-ONLY stand-in for the Supabase endpoints the H4 run uses (auth token/user/logout, rest/backups, functions/delete-account).
// It exists to dry-run the scenario script offline. It is NOT evidence about the real server: it mimics the documented
// shapes (timestamptz returned as `YYYY-MM-DDTHH:MM:SS.ffffff+00:00`, filters compared as instants, 23505/23503 codes).
import http from "node:http";
import crypto from "node:crypto";

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");

function pgText(ms) {
  const iso = new Date(ms).toISOString(); // .mmmZ
  const frac = iso.slice(20, 23).replace(/0+$/, "");
  return `${iso.slice(0, 19)}${frac ? "." + frac : ""}+00:00`;
}

export function startFakeSupabase({ users }) {
  // users: { email: password }
  const accounts = new Map(); // id -> { id, email, password, deleted }
  const byEmail = new Map();
  for (const [email, password] of Object.entries(users)) {
    const a = { id: crypto.randomUUID(), email, password, deleted: false };
    accounts.set(a.id, a); byEmail.set(email, a);
  }
  const rows = new Map(); // user_id -> { payload, updatedMs }
  const log = []; // { method, path, status, fault? }
  let dropUsed = false;
  const state = { faultsEnabled: true };

  const tokenFor = (a) => {
    const now = Math.floor(Date.now() / 1000);
    return `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: a.id, email: a.email, aud: "authenticated", role: "authenticated", exp: now + 3600, iat: now })}.sig`;
  };
  const userObj = (a) => ({ id: a.id, aud: "authenticated", role: "authenticated", email: a.email, app_metadata: { provider: "email" }, user_metadata: {}, created_at: new Date().toISOString() });
  const authUser = (req) => {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization ?? "");
    if (!m) return null;
    try { const p = JSON.parse(Buffer.from(m[1].split(".")[1], "base64url").toString()); return accounts.get(p.sub) ?? null; } catch { return null; }
  };

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      const bodyText = Buffer.concat(chunks).toString();
      const json = (status, obj, headers = {}) => { res.writeHead(status, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(obj)); log.push({ method: req.method, path: url.pathname, status }); };
      const q = (k) => url.searchParams.get(k);
      const strip = (v) => (v ?? "").replace(/^eq\./, "");
      const wantsFault = req.headers["x-mjc-fault"] === "drop-response-once" && !dropUsed && state.faultsEnabled && (req.method === "POST" || req.method === "PATCH");
      const finish = (status, obj) => {
        if (wantsFault) { dropUsed = true; log.push({ method: req.method, path: url.pathname, status, fault: "response-dropped" }); req.socket.destroy(); return; }
        json(status, obj);
      };
      if (url.pathname === "/auth/v1/token" && req.method === "POST") {
        if (q("grant_type") === "password") {
          const b = JSON.parse(bodyText);
          const a = byEmail.get(b.email);
          if (!a || a.deleted || a.password !== b.password) return json(400, { code: 400, error_code: "invalid_credentials", msg: "Invalid login credentials" });
          return json(200, { access_token: tokenFor(a), token_type: "bearer", expires_in: 3600, expires_at: Math.floor(Date.now() / 1000) + 3600, refresh_token: crypto.randomUUID().slice(0, 12), user: userObj(a) });
        }
        return json(400, { error: "unsupported" });
      }
      if (url.pathname === "/auth/v1/user" && req.method === "GET") { const a = authUser(req); return a && !a.deleted ? json(200, userObj(a)) : json(401, { msg: "bad jwt" }); }
      if (url.pathname === "/auth/v1/logout") { res.writeHead(204); res.end(); log.push({ method: req.method, path: url.pathname, status: 204 }); return; }
      if (url.pathname === "/functions/v1/delete-account" && req.method === "POST") {
        const a = authUser(req); if (!a) return json(401, { error: "unauthorized" });
        a.deleted = true; rows.delete(a.id); return json(200, { ok: true });
      }
      if (url.pathname === "/rest/v1/backups") {
        const a = authUser(req); if (!a) return json(401, { message: "JWT" });
        if (req.method === "GET") {
          const uid = strip(q("user_id")); const row = uid === a.id ? rows.get(uid) : undefined;
          const accept = req.headers.accept ?? "";
          if (accept.includes("vnd.pgrst.object")) return row ? json(200, { payload: row.payload, updated_at: pgText(row.updatedMs) }) : json(406, { code: "PGRST116", message: "no rows" });
          return json(200, row ? [{ payload: row.payload, updated_at: pgText(row.updatedMs) }] : []);
        }
        if (req.method === "POST") {
          const b = JSON.parse(bodyText);
          if (a.deleted) return finish(409, { code: "23503", message: 'insert or update on table "backups" violates foreign key constraint' });
          if (rows.has(b.user_id)) return finish(409, { code: "23505", message: "duplicate key" });
          rows.set(b.user_id, { payload: b.payload, updatedMs: Date.parse(b.updated_at) });
          return finish(201, [{ updated_at: pgText(Date.parse(b.updated_at)) }]);
        }
        if (req.method === "PATCH") {
          const uid = strip(q("user_id")); const row = rows.get(uid);
          const b = JSON.parse(bodyText);
          if (!row || Date.parse(strip(q("updated_at"))) !== row.updatedMs) return finish(200, []);
          rows.set(uid, { payload: b.payload, updatedMs: Date.parse(b.updated_at) });
          return finish(200, [{ updated_at: pgText(Date.parse(b.updated_at)) }]);
        }
        if (req.method === "DELETE") { rows.delete(strip(q("user_id"))); res.writeHead(204); res.end(); log.push({ method: "DELETE", path: url.pathname, status: 204 }); return; }
      }
      json(404, { message: "not found" });
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    server, rows, accounts, log, state,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  })));
}
