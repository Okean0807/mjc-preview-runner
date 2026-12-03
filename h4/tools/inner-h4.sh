#!/usr/bin/env bash
# Runs as root INSIDE the fresh namespaces; drops to the unprivileged uid before executing anything untrusted.
# Secret transport (Phase 5.29.1 corrective): secrets are NEVER in argv and NEVER in this script's environment. They arrive on file
# descriptor 3 (a pipe, inherited from the supervisor), are consumed by launch.py, and reach ONLY the final command's environment.
set -euo pipefail
# ISOLATION GUARD (fail closed): this script mounts, sets a sysctl and starts services. It may run ONLY as PID 1 of the fresh pid namespace AND in a
# network namespace that has nothing but loopback, i.e. inside what sandbox-run.sh created. Anywhere else it refuses before touching anything.
[ "$$" -eq 1 ] || { echo "inner: not PID 1 of a fresh pid namespace - refusing to run outside the sandbox" >&2; exit 2; }
IFACES="$(awk 'NR>2 {gsub(":", "", $1); print $1}' /proc/net/dev | tr '\n' ' ')"
[ "$IFACES" = "lo " ] || { echo "inner: network namespace is not loopback-only - refusing to run outside the sandbox" >&2; exit 2; }
exec 4<&3 3<&-            # keep the carrier on fd 4 for the launcher; no other command inherits fd 3 (stdin is /dev/null already)
python3 "$MJC_TOOLS/lo-up.py" 4<&-
echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
mount --bind "$MJC_WORK_DIR/hosts-ns" /etc/hosts
mount -t tmpfs -o size=64k,mode=0555 tmpfs /home
mount -t tmpfs -o size=64k,mode=0555 tmpfs /root 2>/dev/null || true
ulimit -c 0
PY="$(command -v python3)"
OUT="$MJC_WORK_DIR/out"
# relay: own uid, empty environment, no carrier descriptor, no stdin
setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs --bounding-set=-all env -i "PATH=/usr/bin:/bin" "$MJC_NODE" "$MJC_TOOLS/relay.mjs" --port 443 --unix "$MJC_WORK_DIR/sock/gw.sock" 4<&- </dev/null &
for _ in $(seq 1 50); do (exec 5<>/dev/tcp/127.0.0.1/443) 2>/dev/null && break; sleep 0.1; done
NODE_DIR="$(dirname "$MJC_NODE")"
# one launcher for every mode: drop privileges, then launch.py builds the environment and execve()s the command
LAUNCH=(setpriv --reuid=mjcrun --regid=mjcrun --clear-groups --no-new-privs --bounding-set=-all "$PY" "$MJC_TOOLS/launch.py")
COMMON=(--env "PATH=$NODE_DIR:/usr/bin:/bin" --env "HOME=$OUT/home" --env "TMPDIR=$OUT/tmp" --env "NODE_EXTRA_CA_CERTS=$MJC_WORK_DIR/ca/ca.crt" --chdir "$OUT/work")
case "$MJC_MODE_SANDBOX" in
  canary)
    exec "${LAUNCH[@]}" "${COMMON[@]}" --env "MJC_CANARY_HOST=$MJC_HOST" --env "MJC_CANARY_RUNNER=$MJC_RUNNER" --env "MJC_CANARY_WORK=$MJC_WORK_DIR" -- "$MJC_NODE" "$MJC_TOOLS/canary-h4.mjs" 4<&- ;;
  h4)
    # exactly these five names, all required; anything else on the carrier makes launch.py refuse (exit 2) before the harness starts
    exec "${LAUNCH[@]}" --fd 4 --allow MJC_A_EMAIL,MJC_A_PASSWORD,MJC_B_EMAIL,MJC_B_PASSWORD,MJC_PREVIEW_KEY --require-all "${COMMON[@]}" \
      --env "MJC_PREVIEW_URL=https://$MJC_HOST" --env "MJC_H4_BUNDLE=$MJC_RUNNER/cloud.bundle.mjs" --stdout "$OUT/stdout.txt" --stderr "$OUT/stderr.txt" \
      -- "$MJC_NODE" "$MJC_RUNNER/h4-run.mjs" ;;
  exec)
    # TEST ONLY (sandbox-run.sh refuses it unless MJC_GATEWAY_TEST_MODE=1). Names of dummy secrets in MJC_TEST_ALLOW; values arrive on the carrier.
    if [ -n "${MJC_TEST_ALLOW:-}" ]; then
      exec "${LAUNCH[@]}" --fd 4 --allow "$MJC_TEST_ALLOW" "${COMMON[@]}" --env "MJC_CANARY_HOST=$MJC_HOST" --env "MJC_CANARY_RUNNER=$MJC_RUNNER" --env "MJC_CANARY_WORK=$MJC_WORK_DIR" -- "$@"
    else
      exec "${LAUNCH[@]}" "${COMMON[@]}" --env "MJC_CANARY_HOST=$MJC_HOST" --env "MJC_CANARY_RUNNER=$MJC_RUNNER" --env "MJC_CANARY_WORK=$MJC_WORK_DIR" -- "$@" 4<&-
    fi ;;
  *) echo "inner: bad mode" >&2; exit 2 ;;
esac
