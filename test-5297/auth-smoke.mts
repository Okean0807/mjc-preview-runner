// Authenticates through sandbox + gateway with credentials taken from the ENVIRONMENT (as the harness does), using the unchanged guards.
import { createClient } from "@supabase/supabase-js";
import { assertPreviewTarget, createGuardedFetch } from "/opt/mjc/runner/preview-harness/lib.ts";
const url = `https://${process.env.MJC_CANARY_HOST}`; assertPreviewTarget(url);
const guarded = createGuardedFetch({ baseFetch: globalThis.fetch, record: () => {}, getKind: () => "smoke" });
const sb = createClient(url, process.env.MJC_PREVIEW_KEY!, { global: { fetch: guarded as never }, auth: { persistSession: false, autoRefreshToken: false } });
const a = await sb.auth.signInWithPassword({ email: process.env.MJC_A_EMAIL!, password: process.env.MJC_A_PASSWORD! });
const b = await sb.auth.signInWithPassword({ email: process.env.MJC_B_EMAIL!, password: process.env.MJC_B_PASSWORD! });
const sel = await sb.from("backups").select("payload, updated_at").eq("user_id", a.data.user?.id ?? "x").maybeSingle();
const so = await sb.auth.signOut({ scope: "global" });
const res = { signInA: a.error ? "error" : "ok", signInB: b.error ? "error" : "ok", select: sel.error ? "error" : "ok", signOut: so.error ? "error" : "ok" };
console.log(JSON.stringify(res)); process.exit(Object.values(res).every((x) => x === "ok") ? 0 : 1);
