// MJC egress gateway policy for the H4 series (T-29). Pure functions, unit-tested (policy-h4.test.mjs). Independent of the Part 1 routes:
// policy.mjs (pinned in mjc-5291-tools.zip, hash-verified by the workflow) stays byte-identical and is only used for the host rules.
// The gateway forwards ONLY what this module allows, to ONE fixed upstream host. Differences to Part 1: the endpoints the REAL app client uses
// (GET /auth/v1/user, POST /functions/v1/delete-account) and one narrowly defined fault: drop the response of ONE write to `backups`.
// Host validation (shape + the Production denylist) is delegated to the pinned policy.mjs, so no project reference is repeated in this repository file.
import { HOST_RE, DENIED_HOSTS, assertAllowedHost } from "./policy.mjs";
export { HOST_RE, DENIED_HOSTS, assertAllowedHost };

// EXACT list of what H4 may reach. Everything else is answered locally with 403/405 and never leaves the sandbox.
export const ROUTES = [
  { id: "auth-token", path: "/auth/v1/token", methods: ["POST"], query: (q) => q === "grant_type=password" || q === "grant_type=refresh_token" },
  { id: "auth-user", path: "/auth/v1/user", methods: ["GET"], query: (q) => q === "" },
  { id: "auth-logout", path: "/auth/v1/logout", methods: ["POST"], query: (q) => q === "" || /^scope=(global|local|others)$/.test(q) },
  { id: "rest-backups", path: "/rest/v1/backups", methods: ["GET", "POST", "PATCH", "DELETE"], query: (q) => q.length <= 2000 && /^[\x21-\x7e]*$/.test(q) && !q.includes("#") && !q.includes("\\") },
  { id: "rest-user-cloud-consent", path: "/rest/v1/user_cloud_consent", methods: ["GET"], query: (q) => q.length <= 2000 && /^[\x21-\x7e]*$/.test(q) && !q.includes("#") && !q.includes("\\") },
  { id: "rpc-grant-cloud-consent", path: "/rest/v1/rpc/grant_cloud_consent", methods: ["POST"], query: (q) => q === "" },
  { id: "rpc-withdraw-cloud-consent", path: "/rest/v1/rpc/withdraw_cloud_consent", methods: ["POST"], query: (q) => q === "" },
  { id: "fn-delete-account", path: "/functions/v1/delete-account", methods: ["POST"], query: (q) => q === "" },
];

/** @returns {{ok:true, route:string, pathname:string, search:string} | {ok:false, status:number, reason:string}} */
export function decide({ method, url, hostHeader }, allowedHost) {
  const host = String(hostHeader ?? "").toLowerCase().replace(/:443$/, "");
  if (host !== allowedHost) return { ok: false, status: 421, reason: "host-header" };
  if (typeof url !== "string" || !url.startsWith("/") || url.startsWith("//") || /[\s#\\]/.test(url)) return { ok: false, status: 403, reason: "malformed-url" };
  const qi = url.indexOf("?");
  const pathname = qi === -1 ? url : url.slice(0, qi);
  const search = qi === -1 ? "" : url.slice(qi + 1);
  if (pathname.includes("%") || pathname.includes("..") || pathname.includes("//")) return { ok: false, status: 403, reason: "path-encoding" };
  const route = ROUTES.find((r) => r.path === pathname);
  if (!route) return { ok: false, status: 403, reason: "path-not-allowed" };
  if (!route.methods.includes(String(method))) return { ok: false, status: 405, reason: "method-not-allowed" };
  if (!route.query(search)) return { ok: false, status: 403, reason: "query-not-allowed" };
  return { ok: true, route: route.id, pathname, search };
}

// Fault header (client → gateway only; never forwarded). The ONLY accepted value; honoured only for a write to `backups`.
export const FAULT_HEADER = "x-mjc-fault";
export const FAULT_DROP_ONCE = "drop-response-once";

/** @returns {"drop"|"ignored-value"|"ignored-route"|"none"} */
export function faultRequest(headers, decision, method) {
  const v = headers?.[FAULT_HEADER];
  if (v === undefined) return "none";
  if (v !== FAULT_DROP_ONCE) return "ignored-value";
  if (!decision.ok || decision.route !== "rest-backups" || (method !== "POST" && method !== "PATCH")) return "ignored-route";
  return "drop";
}

/** One-shot budget: the response of exactly ONE write is dropped per gateway lifetime. */
export function makeDropBudget(times = 1) {
  let left = times;
  return { take() { if (left > 0) { left -= 1; return true; } return false; }, get left() { return left; } };
}

// Header allow-lists (everything else is dropped in both directions; cookies never pass; the fault header is NOT in the forward list).
export const FORWARD_REQ_HEADERS = ["authorization", "apikey", "content-type", "accept", "prefer", "x-client-info", "x-supabase-api-version", "accept-profile", "content-profile", "range"];
export const FORWARD_RES_HEADERS = ["content-type", "content-range", "content-length", "x-supabase-api-version", "preference-applied", "date"];
