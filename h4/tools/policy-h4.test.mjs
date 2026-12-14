// Offline tests for the H4 gateway policy (no network). Run from the assembled tools directory (policy.mjs is the pinned original).
import test from "node:test";
import assert from "node:assert/strict";
import { decide, faultRequest, makeDropBudget, ROUTES, FORWARD_REQ_HEADERS, FAULT_HEADER, assertAllowedHost } from "./policy-h4.mjs";

const HOST = "aaaaaaaaaaaaaaaaaaaa.supabase.co"; // dummy, shape only
const d = (method, url, hostHeader = HOST) => decide({ method, url, hostHeader }, HOST);

test("allowed routes are exactly the eight H4 endpoints", () => {
  assert.deepEqual(ROUTES.map((r) => `${r.methods.join("|")} ${r.path}`).sort(), [
    "GET|POST|PATCH|DELETE /rest/v1/backups",
    "GET /auth/v1/user",
    "GET /rest/v1/user_cloud_consent",
    "POST /auth/v1/logout",
    "POST /auth/v1/token",
    "POST /functions/v1/delete-account",
    "POST /rest/v1/rpc/grant_cloud_consent",
    "POST /rest/v1/rpc/withdraw_cloud_consent",
  ].sort());
});

test("allowed requests", () => {
  assert.equal(d("POST", "/auth/v1/token?grant_type=password").route, "auth-token");
  assert.equal(d("POST", "/auth/v1/token?grant_type=refresh_token").route, "auth-token");
  assert.equal(d("GET", "/auth/v1/user").route, "auth-user");
  assert.equal(d("POST", "/auth/v1/logout?scope=local").route, "auth-logout");
  assert.equal(d("GET", "/rest/v1/backups?select=payload,updated_at&user_id=eq.1").route, "rest-backups");
  assert.equal(d("PATCH", "/rest/v1/backups?user_id=eq.1&updated_at=eq.2026-01-01T00%3A00%3A00.000Z&select=updated_at").route, "rest-backups");
  assert.equal(d("GET", "/rest/v1/user_cloud_consent?select=status,consent_epoch&user_id=eq.1").route, "rest-user-cloud-consent");
  assert.equal(d("POST", "/rest/v1/rpc/grant_cloud_consent").route, "rpc-grant-cloud-consent");
  assert.equal(d("POST", "/rest/v1/rpc/withdraw_cloud_consent").route, "rpc-withdraw-cloud-consent");
  assert.equal(d("POST", "/functions/v1/delete-account").route, "fn-delete-account");
});

test("everything else is refused locally", () => {
  const cases = [
    ["POST", "/auth/v1/token?grant_type=otp", 403], ["POST", "/auth/v1/user", 405], ["GET", "/auth/v1/token", 405], ["POST", "/auth/v1/signup", 403],
    ["GET", "/auth/v1/admin/users", 403], ["GET", "/rest/v1/documents", 403], ["POST", "/rest/v1/rpc/x", 403], ["GET", "/rest/v1/", 403],
    ["POST", "/rest/v1/user_cloud_consent", 405], ["PATCH", "/rest/v1/user_cloud_consent", 405], ["DELETE", "/rest/v1/user_cloud_consent", 405],
    ["GET", "/rest/v1/rpc/grant_cloud_consent", 405], ["POST", "/rest/v1/rpc/grant_cloud_consent?x=1", 403],
    ["GET", "/rest/v1/rpc/withdraw_cloud_consent", 405], ["POST", "/rest/v1/rpc/withdraw_cloud_consent?x=1", 403],
    ["GET", "/functions/v1/other", 403], ["POST", "/functions/v1/other", 403], ["GET", "/functions/v1/delete-account", 405],
    ["POST", "/functions/v1/delete-account?x=1", 403], ["POST", "/functions/v1/delete-account/", 403],
    ["GET", "/storage/v1/object/list", 403], ["GET", "/realtime/v1/websocket", 403], ["OPTIONS", "/rest/v1/backups", 405],
    ["GET", "/rest/v1/backups%2f..%2fdocuments", 403], ["GET", "/rest/v1/backups/../documents", 403], ["GET", "//evil/rest/v1/backups", 403],
  ];
  for (const [m, u, st] of cases) { const r = d(m, u); assert.equal(r.ok, false, `${m} ${u}`); assert.equal(r.status, st, `${m} ${u}`); }
  assert.equal(d("GET", "/rest/v1/backups", "other-project.supabase.co").status, 421);
});

test("fault header: only the exact value, only POST/PATCH to backups", () => {
  const ok = d("PATCH", "/rest/v1/backups?user_id=eq.1");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, ok, "PATCH"), "drop");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("POST", "/rest/v1/backups"), "POST"), "drop");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("GET", "/rest/v1/backups"), "GET"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("DELETE", "/rest/v1/backups"), "DELETE"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("POST", "/auth/v1/token?grant_type=password"), "POST"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("POST", "/rest/v1/rpc/grant_cloud_consent"), "POST"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("POST", "/rest/v1/rpc/withdraw_cloud_consent"), "POST"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("POST", "/functions/v1/delete-account"), "POST"), "ignored-route");
  assert.equal(faultRequest({ [FAULT_HEADER]: "Drop-Response-Once" }, ok, "PATCH"), "ignored-value");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-twice" }, ok, "PATCH"), "ignored-value");
  assert.equal(faultRequest({}, ok, "PATCH"), "none");
  assert.equal(faultRequest({ [FAULT_HEADER]: "drop-response-once" }, d("PATCH", "/storage/v1/x"), "PATCH"), "ignored-route");
});

test("drop budget: exactly once", () => {
  const b = makeDropBudget(1);
  assert.equal(b.take(), true); assert.equal(b.take(), false); assert.equal(b.take(), false); assert.equal(b.left, 0);
});

test("the fault header is never forwarded; host rules come from the pinned policy", () => {
  assert.equal(FORWARD_REQ_HEADERS.includes(FAULT_HEADER), false);
  assert.throws(() => assertAllowedHost("short.supabase.co"));
  assert.throws(() => assertAllowedHost("aaaaaaaaaaaaaaaaaaaa.example.com"));
  assert.equal(assertAllowedHost(HOST), HOST);
});
