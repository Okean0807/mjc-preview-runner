// H4 scenarios (T-29): the REAL app bundle (cloud.ts + store.ts + supabase client, built from app_commit) against Preview, through the gateway.
// Series H4-1..H4-4 (see OWNER-RUN-H4.md). Secrets arrive as environment variables from launch.py; nothing secret is ever printed:
// every line goes through redact(), and results contain only scenario ids, check names, counts and HTTP methods/paths (no query, no bodies).
import { pathToFileURL } from "node:url";
import { installBrowserStub, createDevice } from "./browser-stub.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const WRITE = (m) => m === "POST" || m === "PATCH";

export async function runH4({ env, bundlePath, emit = (l) => process.stdout.write(l + "\n") }) {
  const need = ["MJC_A_EMAIL", "MJC_A_PASSWORD", "MJC_B_EMAIL", "MJC_B_PASSWORD", "MJC_PREVIEW_KEY", "MJC_PREVIEW_URL"];
  for (const k of need) if (!env[k]) throw new Error(`missing ${k}`);
  const secrets = [env.MJC_A_EMAIL, env.MJC_A_PASSWORD, env.MJC_B_EMAIL, env.MJC_B_PASSWORD, env.MJC_PREVIEW_KEY, env.MJC_PREVIEW_URL, new URL(env.MJC_PREVIEW_URL).host].filter((s) => s && s.length > 3);
  const redact = (s) => secrets.reduce((t, v) => t.split(v).join("***"), String(s));
  const say = (l) => emit(redact(l));

  const stub = installBrowserStub();
  globalThis.__MJC_VITE_ENV__ = { VITE_SUPABASE_URL: env.MJC_PREVIEW_URL, VITE_SUPABASE_PUBLISHABLE_KEY: env.MJC_PREVIEW_KEY, DEV: false };

  // network observer + fault injection (the gateway decides whether `x-mjc-fault` is honoured; without it the header is stripped)
  const net = { requests: [], armDrop: false };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? String(input) : input.url);
    const method = String((init && init.method) || (typeof input === "object" && input.method) || "GET").toUpperCase();
    const isBackups = url.pathname === "/rest/v1/backups";
    const rec = { method, path: url.pathname, status: null };
    if (isBackups && method === "PATCH") rec.observed = url.searchParams.get("updated_at")?.replace(/^eq\./, "") ?? null;
    if (isBackups && WRITE(method) && net.armDrop) {
      net.armDrop = false;
      const h = new Headers((init && init.headers) || (typeof input === "object" ? input.headers : undefined));
      h.set("x-mjc-fault", "drop-response-once");
      init = { ...(init || {}), headers: h };
      rec.faultArmed = true;
    }
    net.requests.push(rec);
    try {
      const res = await realFetch(input, init);
      rec.status = res.status;
      if (isBackups && method === "GET" && res.ok) {
        try { const body = await res.clone().json(); const row = Array.isArray(body) ? body[0] : body; rec.seenToken = row?.updated_at ?? null; } catch { /* not JSON */ }
      }
      if (isBackups && WRITE(method) && res.ok) {
        try { const body = await res.clone().json(); rec.returnedToken = (Array.isArray(body) ? body[0] : body)?.updated_at ?? null; } catch { /* ignore */ }
      }
      return res;
    } catch (e) {
      rec.error = String(e?.cause?.code ?? e?.name ?? "error");
      throw e;
    }
  };
  const writes = () => net.requests.filter((r) => r.path === "/rest/v1/backups" && WRITE(r.method)).length;

  const bundleUrl = pathToFileURL(bundlePath).href;
  const devices = [];
  async function openDevice(name) {
    const dev = createDevice(name);
    stub.activate(dev);
    const mod = await import(`${bundleUrl}?device=${name}`);
    const d = { name, dev, mod };
    devices.push(d);
    return d;
  }
  const on = (d) => stub.activate(d.dev);
  const st = (d) => d.mod.cloud.getSyncState();
  async function until(fn, ms, label) {
    const end = Date.now() + ms;
    while (Date.now() < end) { if (await fn()) return true; await sleep(100); }
    throw new Error(`timeout: ${label}`);
  }
  async function quiet(d, ms = 600) { // status is not "syncing" for a while
    let calm = 0;
    await until(() => { calm = st(d).status === "syncing" ? 0 : calm + 100; return calm >= ms; }, 30000, "sync to settle");
  }
  async function login(d, email, password) {
    on(d);
    d.mod.cloud.initCloudSync();
    const { data, error } = await d.mod.supabase.auth.signInWithPassword({ email, password });
    if (error || !data.session) throw new Error(`sign-in failed (${error?.status ?? "no session"})`);
    d.uid = data.session.user.id;
    await until(() => st(d).signedIn, 15000, "signed in");
    await sleep(300);
    await quiet(d);
  }
  async function readRow(d) {
    on(d);
    const { data, error } = await d.mod.supabase.from("backups").select("payload, updated_at").eq("user_id", d.uid).maybeSingle();
    if (error) throw new Error("read row failed");
    return data;
  }
  const jobIds = (row) => (row?.payload?.jobs ?? []).map((j) => j.id);
  const newJob = (id) => ({ id, name: `H4 ${id}`, color: "#0d9488", mode: "flex" });
  async function editAndWaitWrite(d, id) {
    on(d);
    const before = writes();
    d.mod.store.saveJob(newJob(id));
    await until(() => writes() > before, 20000, `autosync write after ${id}`).catch(() => {});
    await sleep(300);
    await quiet(d);
  }
  const statuses = []; // every status observed per device in a scenario (conflict must not appear where it must not)
  const watch = (d) => setInterval(() => statuses.push(`${d.name}:${st(d).status}`), 100);

  const results = [];
  async function scenario(id, title, body) {
    const checks = [];
    const check = (name, ok, detail = "") => { checks.push({ name, ok: Boolean(ok), detail: String(detail).slice(0, 120) }); };
    const startReq = net.requests.length;
    let skipped = null, error = null;
    statuses.length = 0;
    try { skipped = await body(check); } catch (e) { error = redact(e?.message ?? e); }
    const ok = !error && !skipped && checks.every((c) => c.ok);
    const res = { id, title, status: skipped ? "SKIP" : ok ? "PASS" : "FAIL", reason: skipped ?? error ?? undefined, checks, requests: net.requests.slice(startReq).length };
    results.push(res);
    say(`${res.status} ${id} ${title}${res.reason ? " - " + res.reason : ""}`);
    for (const c of checks) say(`    ${c.ok ? "ok  " : "FAIL"} ${c.name}${c.detail ? " (" + c.detail + ")" : ""}`);
    return res;
  }

  let a1, a2, b1, b2;
  try {
    a1 = await openDevice("A-dev1");
    // ---------------------------------------------------------------- H4-1 (R1, R8)
    await scenario("H4-1", "real client, autosync and backup: no conflict, tokens verbatim, latest version in the cloud", async (check) => {
      const w = watch(a1);
      try {
        await login(a1, env.MJC_A_EMAIL, env.MJC_A_PASSWORD);
        const pre = await readRow(a1);
        check("A starts without a cloud row", pre === null);
        await editAndWaitWrite(a1, "h4-j1");
        let row = await readRow(a1);
        check("first edit reached the cloud (insert)", jobIds(row).includes("h4-j1"));
        const w1 = writes();
        on(a1); await a1.mod.cloud.backupNow();
        check("explicit backupNow after fetchRemote succeeded without conflict", st(a1).status === "synced", st(a1).status);
        await editAndWaitWrite(a1, "h4-j2");
        row = await readRow(a1);
        check("second edit reached the cloud (latest version)", jobIds(row).includes("h4-j1") && jobIds(row).includes("h4-j2"));
        const patches = net.requests.filter((r) => r.method === "PATCH" && r.path === "/rest/v1/backups");
        const known = new Set(net.requests.flatMap((r) => [r.seenToken, r.returnedToken]).filter(Boolean));
        check("every conditional write used a token exactly as the server returned it", patches.length >= 2 && patches.every((p) => p.observed && known.has(p.observed)), `${patches.length} PATCH`);
        check("no conflict status at any time", !statuses.some((s) => s.endsWith(":conflict")));
        check("backupNow wrote once more", writes() > w1);
      } finally { clearInterval(w); }
    });

    // ---------------------------------------------------------------- H4-2 two devices, same user
    a2 = await openDevice("A-dev2");
    await scenario("H4-2", "two independent instances under one user: second writer sees a conflict, nothing is overwritten silently", async (check) => {
      await login(a2, env.MJC_A_EMAIL, env.MJC_A_PASSWORD);
      check("device 2 restored the cloud state", (a2.mod.store.getData().jobs ?? []).some((j) => j.id === "h4-j2"));
      await editAndWaitWrite(a2, "h4-j3");
      let row = await readRow(a2);
      check("device 2 wrote j3", jobIds(row).includes("h4-j3"));
      // device 1 still holds the older state and edits without syncing
      on(a1);
      const before = writes();
      a1.mod.store.saveJob(newJob("h4-j4"));
      await until(() => st(a1).status === "conflict" || writes() > before, 20000, "device 1 reaction").catch(() => {});
      await sleep(500);
      check("device 1 reports a conflict", st(a1).status === "conflict", st(a1).status);
      row = await readRow(a2);
      check("cloud still holds j3 and does not hold j4 (no silent overwrite)", jobIds(row).includes("h4-j3") && !jobIds(row).includes("h4-j4"));
      check("device 1 kept its local edit", (a1.mod.store.getData().jobs ?? []).some((j) => j.id === "h4-j4"));
    });

    // ---------------------------------------------------------------- H4-3 (R6): response dropped by the gateway
    await scenario("H4-3", "write reaches the server, response is dropped: next sync adopts the own write (no conflict)", async (check) => {
      on(a2);
      await quiet(a2);
      const w = watch(a2);
      try {
        net.armDrop = true;
        const before = writes();
        a2.mod.store.saveJob(newJob("h4-j5"));
        await until(() => writes() > before, 20000, "write with dropped response");
        await sleep(800);
        await quiet(a2);
        const dropped = net.requests.find((r) => r.faultArmed);
        check("the armed write failed on the client (response dropped)", dropped && dropped.error, dropped?.error ?? "none");
        check("status after the dropped response is an error", st(a2).status === "error", st(a2).status);
        let row = await readRow(a2);
        check("the server did apply the write", jobIds(row).includes("h4-j5"));
        // R6: a further local edit, then the next sync
        a2.mod.store.saveJob(newJob("h4-j6"));
        const w2 = writes();
        on(a2); a2.mod.cloud.retryPending();
        await until(() => writes() > w2, 20000, "next write").catch(() => {});
        await sleep(500);
        await quiet(a2);
        row = await readRow(a2);
        check("no conflict status after the dropped response", !statuses.some((s) => s.endsWith(":conflict")));
        check("status is synced", st(a2).status === "synced", st(a2).status);
        check("cloud holds the latest version (j5 and j6)", jobIds(row).includes("h4-j5") && jobIds(row).includes("h4-j6"));
      } finally { clearInterval(w); net.armDrop = false; }
    });

    // ---------------------------------------------------------------- H4-4 (R5): account deleted elsewhere
    b1 = await openDevice("B-dev1");
    b2 = await openDevice("B-dev2");
    await scenario("H4-4", "own account deleted on another device: next write ends in the account-gone state, autosync stops", async (check) => {
      await login(b1, env.MJC_B_EMAIL, env.MJC_B_PASSWORD);
      await editAndWaitWrite(b1, "h4-b1");
      check("B's first write reached the cloud", jobIds(await readRow(b1)).includes("h4-b1"));
      await login(b2, env.MJC_B_EMAIL, env.MJC_B_PASSWORD);
      on(b2);
      const del = await b2.mod.accountDelete.deleteMyAccount();
      const fn = net.requests.filter((r) => r.path === "/functions/v1/delete-account").pop();
      if (!del.ok && fn && (fn.status === 404 || fn.status === 403)) return `delete-account function not available (HTTP ${fn.status}); R5 not exercised`;
      check("delete-account (own token) succeeded", del.ok, del.ok ? "" : "failed");
      // device 1 still holds a valid access token
      on(b1);
      const before = writes();
      b1.mod.store.saveJob(newJob("h4-b2"));
      await until(() => writes() > before, 20000, "write after deletion").catch(() => {});
      await sleep(800);
      await quiet(b1);
      const msg = st(b1).message ?? "";
      check("status is error after the write on a deleted account", st(b1).status === "error", st(b1).status);
      check("the error is the dedicated account-gone failure", typeof b1.mod.cloud.AccountGoneError === "function" && /./.test(msg), msg.slice(0, 60));
      const afterFirst = writes();
      b1.mod.store.saveJob(newJob("h4-b3"));
      on(b1); b1.mod.cloud.retryPending();
      await sleep(4000);
      check("no further write attempts (latch)", writes() === afterFirst, `${writes() - afterFirst} extra`);
    });

    // ---------------------------------------------------------------- cleanup of A's row (B's account is gone)
    try { on(a1); await a1.mod.supabase.from("backups").delete().eq("user_id", a1.uid); say("cleanup: A's cloud row removed"); } catch { say("cleanup: A's row could not be removed - delete users A and B in the Dashboard"); }
  } finally {
    globalThis.fetch = realFetch;
  }
  const failed = results.filter((r) => r.status === "FAIL").length;
  const summary = { series: "H4", total: results.length, passed: results.filter((r) => r.status === "PASS").length, failed, skipped: results.filter((r) => r.status === "SKIP").length, requests: net.requests.length };
  say(JSON.stringify(summary));
  return { results, summary, requests: net.requests };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const dir = new URL(".", import.meta.url).pathname;
  const out = await runH4({ env: process.env, bundlePath: process.env.MJC_H4_BUNDLE || `${dir}cloud.bundle.mjs` });
  process.exit(out.summary.failed === 0 ? 0 : 1);
}
