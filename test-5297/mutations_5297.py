#!/usr/bin/env python3
"""Phase 5.29.7 negative controls (mutation matrix). Each mutation plants ONE defect into the INSTALLED tools (/opt/mjc/tools) and re-runs
smoke_5297.py (MJC_FAST=1). A control PASSES when at least one of the expected checks fails (the defect is detected); the pristine file is restored
from the verified bundle after every run. Run inside `unshare --mount --propagation private` as root.
usage: mutations_5297.py PRISTINE_TOOLS_DIR RESULTS_DIR"""
import json, os, re, shutil, subprocess, sys
PR, OUT = sys.argv[1], sys.argv[2]; T = "/opt/mjc/tools"; HERE = os.path.dirname(os.path.abspath(__file__))
LX = 'os.execve(o["cmd"][0], o["cmd"], env)'
M = [  # id, what, file, old, new, expected failing checks (any)
 ("N1-ARGV", "marker passed through argv (launcher re-execs `env NAME=value ... cmd`)", "launch.py", LX, 'os.execve("/usr/bin/env", ["env", "-i"] + [f"{k}={v}" for k, v in env.items()] + o["cmd"], {})', ["T1.5", "T2.4", "T2.6"]),
 ("N2-FILE", "marker written to a temporary file (launcher dumps the environment into $TMPDIR before exec)", "launch.py", LX, 'open(env.get("TMPDIR", "/tmp") + "/.env-cache", "w").write("\\n".join(f"{k}={v}" for k, v in env.items())); ' + LX, ["T8.1"]),
 ("N3-LOG", "marker reaches the log (launcher prints a value to stderr)", "launch.py", LX, 'os.write(2, ("debug " + env.get("MJC_A_PASSWORD", "") + "\\n").encode()); ' + LX, ["T1.9"]),
 ("N4-FOREIGN", "marker given to a foreign process (launcher starts a sibling `sleep` with the secret environment)", "launch.py", LX, 'import subprocess as _sp; _sp.Popen(["/bin/sleep", "4"], env=env, close_fds=True); ' + LX, ["T1.6"]),
 ("N5-UNKNOWN", "unknown variable accepted by the launcher", "launch.py", 'if n not in allow: die(f"unexpected name {n}")', "pass", ["T5.1", "T5.3", "T7.5"]),
 ("N6-PIPE-TYPE", "carrier type not checked (file/socket accepted)", "launch.py", 'if not stat.S_ISFIFO(st.st_mode): die("the secret carrier is not a pipe (refusing files, sockets, terminals)")', "pass", ["T7.3", "T7.4"]),
 ("N7-PIPE-CORRUPT", "corrupted carrier accepted (missing terminating NUL / truncated stream)", "launch.py", 'if not data.endswith(b"\\0"): die("secret carrier is not NUL-terminated")', 'data = data if data.endswith(b"\\0") else data + b"\\0"', ["T5.3", "T7.5"]),
 ("N8-EMPTY", "empty value and duplicates accepted", "launch.py", 'if n in out: die(f"duplicate name {n}")\n        if not val: die(f"empty value for {n}")', "pass", ["T5.3", "T7.5"]),
 ("N9-ENV-INHERIT", "harness environment not built from scratch (caller environment inherited)", "launch.py", '    env = {}\n    for kv in o["env"]:', '    env = dict(os.environ)\n    for kv in o["env"]:', ["T1.2", "T7.1"]),
 ("N10-FDS", "extra descriptors not closed", "launch.py", "os.closerange(3, 4096)  # nothing", "pass  # nothing", ["T7.2"]),
 ("N11-EXEC-FALLBACK", "launcher error falls through to a shell fallback", "launch.py", 'die(f"exec failed: {e.strerror}")', 'os.execv("/bin/sh", ["sh", "-c", " ".join(o["cmd"])])', ["T7.12"]),
 ("N12-GATEWAY-FD", "gateway inherits the carrier descriptor", "sandbox-run.sh", '>/dev/null 2>"$WORK/gw/gateway.stderr" 3<&- </dev/null &', '>/dev/null 2>"$WORK/gw/gateway.stderr" </dev/null &', ["T1.7", "T1.8"]),
 ("N13-RELAY-FD", "relay inherits the carrier descriptor", "inner.sh", '--unix "$MJC_WORK_DIR/sock/gw.sock" 4<&- </dev/null &', '--unix "$MJC_WORK_DIR/sock/gw.sock" </dev/null &', ["T1.7", "T1.8"]),
 ("N14-PIPE-CHECK", "supervisor accepts a non-pipe stdin in harness mode", "sandbox-run.sh", '[ -p /proc/self/fd/3 ] || { echo "sandbox-run: the secret carrier (stdin) must be a pipe; refusing" >&2; exit 2; }', "true", ["T5.4"]),
 ("N15-NS-FALLBACK", "namespace failure falls back to running the command directly (never inner.sh)", "sandbox-run.sh", 'unshare --net --mount --pid --fork --mount-proc --uts --ipc bash "$TOOLS/inner.sh" "$@"', 'unshare --net --mount --pid --fork --mount-proc --uts --ipc bash "$TOOLS/inner.sh" "$@" || setpriv --reuid=mjcrun --regid=mjcrun --clear-groups --no-new-privs env -i PATH="$PATH" TMPDIR="$WORK/out/tmp" python3 "$TOOLS/launch.py" --env PATH="$PATH" --env TMPDIR="$WORK/out/tmp" --env HOME="$WORK/out/home" --chdir "$WORK/out/work" -- "$@"', ["T5.9"]),
 ("N16-TESTMODE", "test-only exec mode allowed in production", "sandbox-run.sh", 'exec) [ "${MJC_GATEWAY_TEST_MODE:-0}" = 1 ] || { echo "sandbox-run: mode exec is test-only" >&2; exit 2; } ;;', "exec) ;;", ["T5.6"]),
]
res = []
for mid, what, f, a, b, expect in M:
    src = open(f"{PR}/{f}").read()
    if a not in src:
        res.append({"id": mid, "what": what, "applied": False, "verdict": "FAIL (mutation could not be applied)"}); print("NOT-APPLIED", mid, flush=True); continue
    open(f"{T}/{f}", "w").write(src.replace(a, b, 1))
    p = subprocess.run([sys.executable, f"{HERE}/smoke_5297.py"], capture_output=True, text=True, timeout=1200, env={**os.environ, "MJC_FAST": "1", "MJC_RESULTS": ""})
    shutil.copy(f"{PR}/{f}", f"{T}/{f}")
    failed = sorted(set(re.findall(r"^FAIL\s+(T\d+\.\d+)", p.stdout, re.M)))
    hit = [e for e in expect if e in failed]
    ok = bool(hit)
    res.append({"id": mid, "what": what, "file": f, "expected_detection": expect, "actual_failing_checks": failed, "detected_by": hit, "verdict": "PASS (detected)" if ok else "FAIL (NOT detected)"})
    print(f"{'PASS' if ok else 'FAIL'}  {mid:18s} expected {expect} -> failing {failed}", flush=True)
json.dump(res, open(f"{OUT}/mutation-matrix.json", "w"), indent=1)
with open(f"{OUT}/mutation-matrix.md", "w") as m:
    m.write("| ID | Planted defect | Expected behaviour | Actual (failing checks) | Result |\n|---|---|---|---|---|\n")
    for r in res: m.write(f"| {r['id']} | {r['what']} | detected by any of {', '.join(r.get('expected_detection', []))} | {', '.join(r.get('actual_failing_checks', [])) or 'none'} | {r['verdict']} |\n")
bad = [r for r in res if not r["verdict"].startswith("PASS")]
print(f"\n{len(res) - len(bad)}/{len(res)} negative controls detected"); sys.exit(1 if bad else 0)
