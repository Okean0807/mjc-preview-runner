# H4 (T-29): real cloud.ts against Preview — owner instructions

Workflow: `mjc-preview-h4` (separate from `mjc-preview-part1`, which is unchanged).

## What to add
Nothing new. Same Environment `mjc-preview`, same five secrets (MJC_A_EMAIL, MJC_A_PASSWORD, MJC_B_EMAIL, MJC_B_PASSWORD, MJC_PREVIEW_KEY; publishable key only).
Preview must have the Edge Function `delete-account` deployed; if not, H4-4 is reported SKIP (not PASS).

## Users
Two Preview users, A and B, e-mail templates as in Part 1 (`mjc-cas-a-YYYYMMDD-xxxx@example.test`, `mjc-cas-b-...`).
User B is DELETED by scenario H4-4 (that is the test). Create a fresh B for every run; A can be reused (its backup row is removed at the end of the run).

## Order
1. Dry run (automatic on the PR, no secrets) — must be green.
2. Actions → mjc-preview-h4 → Run workflow: `confirm` = `RUN-PREVIEW-ONLY`, `app_commit` = full 40-hex SHA of the release commit.
3. Approve the Environment gate. The job rebuilds the bundle and refuses to continue if its SHA-256 differs from the secret-free job.

## Cleanup
- A: row removed by the run. If the run died midway, delete A's row in `backups` and, if desired, A itself in the Dashboard.
- B: already deleted by H4-4. If H4-4 did not run, delete B in the Dashboard (Authentication → Users).
- Take the user/row fingerprint (counts) before and after, as in Part 1; it must match except for the deleted B.

## What to send back
The job summary (exit code, app_commit, bundle sha256, leak-scan line, stdout with H4-1..H4-4 results, gateway log with method/path/status only). Never send secrets or the Preview address.
