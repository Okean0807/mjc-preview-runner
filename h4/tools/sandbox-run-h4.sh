#!/usr/bin/env bash
# Root-side supervisor. Runs ONE command (canary | harness | custom test command) inside an isolated sandbox:
#  - private network namespace with ONLY loopback (no interface, no route: raw egress is impossible, not merely filtered);
#  - the exact Preview host name resolves (private /etc/hosts) to 127.0.0.1, where an in-namespace relay forwards bytes over a unix socket
#    to the egress gateway, which terminates TLS for that ONE name and forwards allow-listed requests to that ONE upstream host;
#  - private PID/mount/UTS/IPC namespaces, /home masked, unprivileged uid, no_new_privs, empty capability bounding set, no core dumps;
#  - only $MJC_WORK/out is writable by the sandboxed process.
# H4 variant (T-29): gateway-h4.mjs/policy-h4.mjs, mode h4 instead of harness; host from MJC_PREVIEW_HOST (never a built-in default).
# usage: sandbox-run-h4.sh <canary|h4|control|exec> [command...]   (exec = run the given command; used by tests)
set -euo pipefail
# Secret carrier: stdin is moved to fd 3 immediately; every other command gets /dev/null as stdin and (where long-lived) no fd 3.
exec 3<&0 0</dev/null
MODE="${1:?mode}"; shift || true
TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${MJC_WORK:-/run/mjc}"
HOST="${MJC_PREVIEW_HOST:?MJC_PREVIEW_HOST (exact Preview host, taken from the pinned workflow) required}"
RUNNER="${MJC_RUNNER_DIR:?MJC_RUNNER_DIR (read-only runner copy) required}"
NODE_BIN="${MJC_NODE_BIN:-$(command -v node)}"
[[ "$NODE_BIN" = /* && -x "$NODE_BIN" && -f "$NODE_BIN" ]] || { echo "sandbox-run: node binary not found (set MJC_NODE_BIN to an absolute path)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "sandbox-run: must run as root" >&2; exit 2; }
"$NODE_BIN" --input-type=module -e 'import { pathToFileURL } from "node:url"; const { assertAllowedHost } = await import(pathToFileURL(process.argv[1]).href); assertAllowedHost(process.argv[2]);' "$TOOLS/policy.mjs" "$HOST" 2>/dev/null || { echo "sandbox-run-h4: host rejected by policy.mjs (shape or Production denylist)" >&2; exit 2; }
case "$MODE" in canary|h4|control) ;; exec) [ "${MJC_GATEWAY_TEST_MODE:-0}" = 1 ] || { echo "sandbox-run: mode exec is test-only" >&2; exit 2; } ;; *) echo "sandbox-run: bad mode" >&2; exit 2 ;; esac
if [ "$MODE" = h4 ] || { [ "$MODE" = exec ] && [ -n "${MJC_TEST_ALLOW:-}" ]; }; then
  [ -p /proc/self/fd/3 ] || { echo "sandbox-run: the secret carrier (stdin) must be a pipe; refusing" >&2; exit 2; }
fi
for u in mjcgw mjcrun; do id "$u" >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin "$u" 3<&-; done
GW_UID="$(id -u mjcgw)"; RUN_UID="$(id -u mjcrun)"
[ "$GW_UID" != "$RUN_UID" ] || { echo "sandbox-run: uids must differ" >&2; exit 2; }
umask 022
mkdir -p "$WORK"; chmod 0755 "$WORK"
install -d -m 0755 "$WORK/ca"
install -d -m 0755 -o mjcgw -g mjcgw "$WORK/sock"
install -d -m 0750 -o root -g mjcgw "$WORK/pki"
install -d -m 0700 -o mjcrun -g mjcrun "$WORK/out" "$WORK/out/home" "$WORK/out/tmp" "$WORK/out/work"
install -d -m 0750 -o mjcgw -g mjcgw "$WORK/gw"
"$TOOLS/make-certs.sh" "$HOST" "$WORK/pki" 3<&-
chown root:mjcgw "$WORK/pki/leaf.key" "$WORK/pki/leaf.crt"; chmod 0440 "$WORK/pki/leaf.key" "$WORK/pki/leaf.crt"
cp "$WORK/pki/ca.crt" "$WORK/ca/ca.crt"; chmod 0644 "$WORK/ca/ca.crt"
printf '127.0.0.1 localhost\n::1 localhost\n127.0.0.1 %s\n' "$HOST" > "$WORK/hosts-ns"
rm -f "$WORK/sock/gw.sock"
GW_ARGS=(--listen "$WORK/sock/gw.sock" --cert "$WORK/pki/leaf.crt" --key "$WORK/pki/leaf.key" --host "$HOST" --log "$WORK/gw/gateway.log" --allow-fault drop-response-once)
[ -z "${MJC_UPSTREAM_CONNECT:-}" ] || GW_ARGS+=(--upstream-connect "$MJC_UPSTREAM_CONNECT")
[ -z "${MJC_UPSTREAM_CA:-}" ] || GW_ARGS+=(--upstream-ca "$MJC_UPSTREAM_CA")
setpriv --reuid=mjcgw --regid=mjcgw --clear-groups --no-new-privs env -i "PATH=/usr/bin:/bin" "MJC_GATEWAY_TEST_MODE=${MJC_GATEWAY_TEST_MODE:-0}" "$NODE_BIN" "$TOOLS/gateway-h4.mjs" "${GW_ARGS[@]}" >/dev/null 2>"$WORK/gw/gateway.stderr" 3<&- </dev/null &
GW_PID=$!
cleanup() { kill "$GW_PID" 2>/dev/null || true; wait "$GW_PID" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 50); do [ -S "$WORK/sock/gw.sock" ] && break; sleep 0.1; done
[ -S "$WORK/sock/gw.sock" ] || { echo "sandbox-run: gateway did not start" >&2; cat "$WORK/gw/gateway.stderr" >&2 || true; exit 3; }
export MJC_TOOLS="$TOOLS" MJC_WORK_DIR="$WORK" MJC_HOST="$HOST" MJC_RUNNER="$RUNNER" MJC_NODE="$NODE_BIN" MJC_MODE_SANDBOX="$MODE"
set +e
if [ "$MODE" = control ]; then
  # NEGATIVE CONTROL: the same canary WITHOUT the namespace sandbox (must FAIL; proves the canary detects a missing sandbox)
  setpriv --reuid=mjcrun --regid=mjcrun --clear-groups --no-new-privs env -i PATH="$(dirname "$NODE_BIN"):/usr/bin:/bin" HOME="$WORK/out/home" TMPDIR="$WORK/out/tmp" \
    NODE_EXTRA_CA_CERTS="$WORK/ca/ca.crt" MJC_CANARY_HOST="$HOST" MJC_CANARY_RUNNER="$RUNNER" MJC_CANARY_WORK="$WORK" "$NODE_BIN" "$TOOLS/canary-h4.mjs" "$@"
  RC=$?
else
  unshare --net --mount --pid --fork --mount-proc --uts --ipc bash "$TOOLS/inner-h4.sh" "$@"
  RC=$?
fi
set -e
# gateway access log (method/path/status only; no query, no headers, no bodies) is part of the evidence and goes through the leak scan
cp "$WORK/gw/gateway.log" "$WORK/out/gateway.log" 2>/dev/null || true
chown mjcrun:mjcrun "$WORK/out/gateway.log" 2>/dev/null || true
exit "$RC"
