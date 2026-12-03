// Build-time entry copied into the checkout of app_commit (never into the app repository). Namespace re-exports on purpose: they do not
// fail to build on older commits that lack a newer export (e.g. AccountGoneError before T-20), so the negative check on an older commit works.
export * as cloud from "./lib/minijob/cloud";
export * as store from "./lib/minijob/store";
export * as accountDelete from "./lib/minijob/account-delete";
export { supabase } from "@/integrations/supabase/client";
