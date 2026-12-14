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

const PLAINTEXT_KEYS = ["shifts", "jobs", "customers", "projects", "payments", "goals", "orders", "settings", "timer"];
const nonEmpty = (v) => typeof v === "string" && v.trim().length > 0;
const posInt = (v) => typeof v === "number" && Number.isInteger(v) && v >= 1;
function isValidEnvelopeV1(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return false;
  for (const k of PLAINTEXT_KEYS) if (k in p) return false;
  if (p.v !== 1 || p.alg !== "AES-256-GCM" || !nonEmpty(p.vault_id) || !posInt(p.rev) || !posInt(p.consent_epoch) || !nonEmpty(p.iv) || !nonEmpty(p.ct)) return false;
  const k = p.kdf, wd = p.wrappedDek, wdr = p.wrappedDekRecovery;
  if (!k || k.alg !== "PBKDF2-HMAC-SHA256" || !posInt(k.iter) || k.iter < 600000 || !nonEmpty(k.salt)) return false;
  if (!wd || wd.alg !== "AES-256-GCM" || !nonEmpty(wd.iv) || !nonEmpty(wd.ct)) return false;
  if (!wdr || wdr.alg !== "AES-256-GCM" || wdr.kdf !== "HKDF-SHA256" || !nonEmpty(wdr.salt) || !nonEmpty(wdr.iv) || !nonEmpty(wdr.ct)) return false;
  return true;
}

export function startFakeSupabase({ users, enforceV11 = false }) {
  // users: { email: password }
  const accounts = new Map(); // id -> { id, email, password, deleted }
  const byEmail = new Map();
  for (const [email, password] of Object.entries(users)) {
    const a = { id: crypto.randomUUID(), email, password, deleted: false };
    accounts.set(a.id, a); byEmail.set(email, a);
  }
  const rows = new Map(); // user_id -> { payload, updatedMs }
  const consents = new Map(); // user_id -> { status, consent_epoch, policy_version, policy_text_sha256, locale, granted_at, withdrawn_at }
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
        a.deleted = true; rows.delete(a.id); consents.delete(a.id); return json(200, { ok: true });
      }
      if (url.pathname === "/rest/v1/rpc/grant_cloud_consent" && req.method === "POST") {
        const a = authUser(req); if (!a || a.deleted) return json(403, { code: "42501", message: "not authenticated" });
        const b = bodyText ? JSON.parse(bodyText) : {};
        if (!nonEmpty(b.p_policy_version)) return json(400, { code: "22023", message: "invalid policy_version" });
        if (typeof b.p_policy_text_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(b.p_policy_text_sha256)) return json(400, { code: "22023", message: "invalid policy_text_sha256" });
        if (!["de", "en", "ru", "tr", "pl"].includes(b.p_locale)) return json(400, { code: "22023", message: "invalid locale" });
        const prev = consents.get(a.id);
        const epoch = prev ? (prev.status === "withdrawn" ? prev.consent_epoch + 1 : prev.consent_epoch) : 1;
        const now = pgText(Date.now());
        consents.set(a.id, { status: "granted", consent_epoch: epoch, policy_version: b.p_policy_version.trim(), policy_text_sha256: b.p_policy_text_sha256, locale: b.p_locale, granted_at: now, withdrawn_at: null });
        return json(200, [{ status: "granted", consent_epoch: epoch, granted_at: now }]);
      }
      if (url.pathname === "/rest/v1/rpc/withdraw_cloud_consent" && req.method === "POST") {
        const a = authUser(req); if (!a) return json(403, { code: "42501", message: "not authenticated" });
        const prev = consents.get(a.id);
        const now = pgText(Date.now());
        const nextEpoch = prev ? prev.consent_epoch + 1 : 0;
        if (prev) consents.set(a.id, { ...prev, status: "withdrawn", consent_epoch: nextEpoch, withdrawn_at: now });
        const deleted = rows.delete(a.id) ? 1 : 0;
        return json(200, [{ status: "withdrawn", consent_epoch: nextEpoch, withdrawn_at: now, backups_deleted: deleted }]);
      }
      if (url.pathname === "/rest/v1/user_cloud_consent" && req.method === "GET") {
        const a = authUser(req); if (!a) return json(401, { message: "JWT" });
        const uid = strip(q("user_id")); const row = uid === a.id ? consents.get(uid) : undefined;
        const accept = req.headers.accept ?? "";
        if (accept.includes("vnd.pgrst.object")) return row ? json(200, { status: row.status, consent_epoch: row.consent_epoch }) : json(406, { code: "PGRST116", message: "no rows" });
        return json(200, row ? [{ status: row.status, consent_epoch: row.consent_epoch }] : []);
      }
      if (url.pathname === "/rest/v1/backups") {
        const a = authUser(req); if (!a) return json(401, { message: "JWT" });
        if (req.method === "GET") {
          const uid = strip(q("user_id")); const row = uid === a.id ? rows.get(uid) : undefined;
          const accept = req.headers.accept ?? "";
          if (accept.includes("vnd.pgrst.object")) return row ? json(200, { payload: row.payload, updated_at: pgText(row.updatedMs) }) : json(406, { code: "PGRST116", message: "no rows" });
          return json(200, row ? [{ payload: row.payload, updated_at: pgText(row.updatedMs) }] : []);
        }
        const checkV11 = (uid, payload) => {
          if (!enforceV11) return null;
          const c = consents.get(uid);
          if (!c || c.status !== "granted") return { status: 403, body: { code: "42501", message: "cloud consent revoked or missing" } };
          if (!posInt(payload?.consent_epoch) || payload.consent_epoch !== c.consent_epoch) return { status: 403, body: { code: "42501", message: "cloud consent epoch stale" } };
          if (!isValidEnvelopeV1(payload)) return { status: 400, body: { code: "23514", message: "violates check constraint backups_payload_e2e_v1_check" } };
          return null;
        };
        if (req.method === "POST") {
          const b = JSON.parse(bodyText);
          const v11Err = checkV11(b.user_id, b.payload);
          if (v11Err) return finish(v11Err.status, v11Err.body);
          if (a.deleted) return finish(409, { code: "23503", message: 'insert or update on table "backups" violates foreign key constraint' });
          if (rows.has(b.user_id)) return finish(409, { code: "23505", message: "duplicate key" });
          rows.set(b.user_id, { payload: b.payload, updatedMs: Date.parse(b.updated_at) });
          return finish(201, [{ updated_at: pgText(Date.parse(b.updated_at)) }]);
        }
        if (req.method === "PATCH") {
          const uid = strip(q("user_id")); const row = rows.get(uid);
          const b = JSON.parse(bodyText);
          if (!row || Date.parse(strip(q("updated_at"))) !== row.updatedMs) return finish(200, []);
          const v11Err = checkV11(uid, b.payload);
          if (v11Err) return finish(v11Err.status, v11Err.body);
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
    server, rows, consents, accounts, log, state,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  })));
}
