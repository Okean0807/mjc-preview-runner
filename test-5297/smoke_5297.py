#!/usr/bin/env python3
"""Phase 5.29.7 runner smoke test of the secret transport (derived from the Phase 5.29.1 corrective suite secret_transport_tests.py).
FAKE markers only; they are ASSEMBLED AT RUNTIME (no complete marker string exists in this file, the workflow or any log), and every printed line is redacted.
MJC_FAST=1 skips the 40-run detector-validity loop (T2.1-T2.3) for mutation runs. MJC_RESULTS=<dir> stores marker-free result files.
Original description: Needs Linux, root, node>=20, python3, openssl, strace, setpriv, unshare.
Layout expected (see rehearsal/REPRODUCE.md): /opt/mjc/{tools,runner,rehearsal,smoke}. DUMMY secrets only. The real harness is NEVER started:
positive runs use the `exec` test mode with stand-in programs; the production `harness` mode is only fed INVALID carriers (launch.py refuses them
before it would execute anything) or a non-pipe stdin (sandbox-run.sh refuses)."""
import hashlib, json, os, shutil, signal, subprocess, sys, tempfile, time
NODE = shutil.which("node")
TOOLS, REH, SMOKE, RUNNER = "/opt/mjc/tools", "/opt/mjc/rehearsal", "/opt/mjc/smoke", "/opt/mjc/runner"
HOST = "sqbrwealracpgkkhozii.supabase.co"; WORK = "/run/mjc-ttest"; HERE = os.path.dirname(os.path.abspath(__file__))
_Y = str(5000 + 297)
D = {n: "FAKE" + "_" + n[4:] + "_MARKER_" + _Y for n in ("MJC_A_EMAIL", "MJC_A_PASSWORD", "MJC_B_EMAIL", "MJC_B_PASSWORD", "MJC_PREVIEW_KEY")}
import base64 as _b64
_RED = sorted(set(list(D.values()) + [_b64.b64encode(v.encode()).decode() for v in D.values()]), key=len, reverse=True)
def redact(t):
    t = str(t)
    for v in _RED: t = t.replace(v, "[MARKER]")
    return t
FAST = os.environ.get("MJC_FAST") == "1"
RESULTS = os.environ.get("MJC_RESULTS")
NAMES = list(D)
res = []
def chk(name, ok, detail=""): res.append(ok); print(redact(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else "")), flush=True)
def rec(d): return b"".join(f"{k}={v}".encode() + b"\0" for k, v in d.items())
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

# ---- stub upstream (records what reaches the "Preview" side; marks the A password) ----
pki = tempfile.mkdtemp(prefix="ttest-pki-"); os.chmod(pki, 0o755)
subprocess.run([f"{TOOLS}/make-certs.sh", HOST, f"{pki}/p"], check=True); [os.chmod(f"{pki}/p/{f}", 0o644) for f in ("leaf.key", "leaf.crt", "ca.crt")]; os.chmod(f"{pki}/p", 0o755)
recfile = f"{pki}/record.jsonl"; open(recfile, "w").close(); os.chmod(recfile, 0o666)
stub = subprocess.Popen([NODE, f"{HERE}/stub-upstream-5297.mjs", "--host", HOST, "--port", "19444", "--key", f"{pki}/p/leaf.key", "--cert", f"{pki}/p/leaf.crt", "--record", recfile, "--mark-sha256", hashlib.sha256(D["MJC_A_PASSWORD"].encode()).hexdigest()], env={"PATH": os.environ["PATH"]}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)

def base_env(extra=None, tools=TOOLS, work=WORK):
    e = {"PATH": os.environ["PATH"], "MJC_WORK": work, "MJC_RUNNER_DIR": RUNNER, "MJC_GATEWAY_TEST_MODE": "1", "MJC_UPSTREAM_CONNECT": "127.0.0.1:19444", "MJC_UPSTREAM_CA": f"{pki}/p/ca.crt"}
    e.update(extra or {}); return e

def run_sandbox(args, carrier=None, env=None, observe=False, strace=None, timeout=90, tools=TOOLS, stdin_file=None, work=WORK):
    shutil.rmtree(work, ignore_errors=True); open(recfile, "w").close()
    r = w = None; ino = ""
    if carrier is not None: r, w = os.pipe(); ino = str(os.fstat(r).st_ino)
    obs = None; stop = tempfile.mktemp(prefix="obs-stop-"); outj = tempfile.mktemp(prefix="obs-out-")
    if observe:
        oe = {"PATH": os.environ["PATH"], "OBS_NAMES": ",".join(NAMES), "OBS_CARRIER_INODE": ino, **D}
        obs = subprocess.Popen([sys.executable, f"{HERE}/observer.py", stop, outj], env=oe); time.sleep(0.5)
    cmd = [f"{tools}/sandbox-run.sh"] + args
    if strace: cmd = ["strace", "-f", "-qq", "-e", "trace=execve", "-s", "8192", "-o", strace] + cmd
    stdin = r if r is not None else (open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL)
    p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or base_env())
    if r is not None:
        os.close(r)
        try: os.write(w, carrier)
        except BrokenPipeError: pass
        os.close(w)
    try: out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired: p.kill(); out, err = p.communicate()
    o = None
    if obs: open(stop, "w").close(); obs.wait(timeout=30); o = json.load(open(outj))
    return p.returncode, out.decode("utf8", "replace"), err.decode("utf8", "replace"), o

ALLOW = ",".join(NAMES)
def exec_args(*cmd): return ["exec", *cmd]
def with_allow(): return base_env({"MJC_TEST_ALLOW": ALLOW})
def ran(): return os.path.exists(f"{WORK}/out/tmp/probe-ran")

print("== T1 actual process tree: argv, environment, carrier, relay/gateway ==")
rc, out, err, o = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "3000"), carrier=rec(D), env=with_allow(), observe=True)
probe = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
chk("probe (the harness stand-in) ran and exited 0", rc == 0 and bool(probe), f"rc={rc} {err[-200:] if rc else ''}")
chk("T1.1 secret values ARE in the harness environment (sha256 of each value equals the dummy)", all(probe.get("env_sha256", {}).get(n) == sha(D[n]) for n in NAMES))
expected_env = {"HOME", "MJC_CANARY_HOST", "MJC_CANARY_RUNNER", "MJC_CANARY_WORK", "NODE_EXTRA_CA_CERTS", "PATH", "TMPDIR"}
chk("T1.2 the harness environment holds NOTHING else (built from scratch: no SUDO_*, MJC_TOOLS, MJC_WORK_DIR, proxy variables, ...)", set(probe.get("extra_env_names", [])) == expected_env, str(sorted(set(probe.get("extra_env_names", [])) ^ expected_env)))
chk("T1.3 the harness's own argv contains no secret value", probe.get("own_cmdline_contains_secret") is False)
chk("T1.4 the observer really ran (sweeps>200) and saw the processes of the chain, incl. the long-lived gateway and relay", bool(o) and o["sweeps"] > 200 and all(any(x in k for k in o["seen"]) for x in ("gateway.mjs", "relay.mjs", "probe.mjs", "unshare", "sandbox-run.sh")), f"sweeps={o and o['sweeps']} seen={sorted(o['seen']) if o else None}")
chk("T1.5 /proc/*/cmdline of EVERY process (sandbox-run.sh, unshare, inner.sh, setpriv, launch.py, relay, gateway, probe, tsx...) never contained a secret value", o is not None and o["argv_hits"] == {}, json.dumps(o["argv_hits"]) if o else "")
holders = set((o or {}).get("environ_holders", {}))
chk("T1.6 only the harness stand-in holds the secrets in its environment (not sandbox-run.sh, unshare, inner.sh, setpriv, launch.py, relay, gateway)", holders <= {"node:probe.mjs"} and "node:probe.mjs" in holders, str(sorted(holders)))
ch = set((o or {}).get("carrier_holders", {}))
chk("T1.7 the carrier pipe is held only by the launch chain (never by relay, gateway, the harness stand-in or any node process)", not any(k.startswith("node") or "relay" in k or "gateway" in k or "probe" in k or "tsx" in k for k in ch) and ("python3:launch.py" in ch or any("launch.py" in k for k in ch)), str(sorted(ch)))
chk("T1.8 the relay and the gateway (long-lived processes next to the secrets) were observed with an empty environment and no carrier", all(("relay.mjs" not in k and "gateway.mjs" not in k) for k in list(holders) + list(ch)) and any("relay.mjs" in k for k in o["seen"]) and any("gateway.mjs" in k for k in o["seen"]))

chk("T1.9 the captured stdout/stderr of the whole run (what would reach the Actions log) contain no marker (raw or base64)", not any(v in out + err for v in _RED))
print("== T8 no intermediate file contains a marker ==")
t0 = time.time() - 2
rc8, out8, err8, o8 = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "500"), carrier=rec(D), env=with_allow(), observe=True)
needles = [v.encode() for v in _RED]; hits8, scanned8 = [], 0
for root in [WORK, "/tmp", "/run", "/dev/shm", "/opt/mjc"] + ([os.environ["RUNNER_TEMP"]] if os.environ.get("RUNNER_TEMP") else []):
    for dp, dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            try:
                st = os.lstat(p)
                if not os.path.isfile(p) or os.path.islink(p) or st.st_mtime < t0 or st.st_size > 50_000_000: continue
                b = open(p, "rb").read(); scanned8 += 1
                if any(n in b for n in needles): hits8.append(p)
            except Exception: pass
chk("T8.1 no file created/modified during a full transport run (sandbox work dir, /tmp, /run, /dev/shm, /opt/mjc, RUNNER_TEMP) contains a marker", rc8 == 0 and not hits8 and scanned8 > 0, f"rc={rc8} scanned={scanned8} files_with_marker={len(hits8)}")
if RESULTS:
    json.dump({k: o8[k] for k in ("sweeps", "argv_hits", "environ_holders", "carrier_holders")} | {"seen": sorted(o8["seen"])}, open(f"{RESULTS}/observer-T8.json", "w"), indent=1)
    json.dump({k: o[k] for k in ("sweeps", "argv_hits", "environ_holders", "carrier_holders")} | {"seen": sorted(o["seen"])} if o else {}, open(f"{RESULTS}/observer-T1.json", "w"), indent=1)
print("== T2 detector validity: the observer and strace must catch the FORMER transport ==")
if not FAST:
    hits = 0; sweeps_total = 0
    for i in range(40):
        shutil.rmtree(WORK, ignore_errors=True)
        stop = tempfile.mktemp(); outj = tempfile.mktemp()
        obs = subprocess.Popen([sys.executable, f"{HERE}/observer.py", stop, outj], env={"PATH": os.environ["PATH"], "OBS_NAMES": ",".join(NAMES), **D}); time.sleep(0.3)
        subprocess.run([f"{HERE}/old-transport-control.sh"], env={"PATH": os.environ["PATH"], **D}, capture_output=True)
        open(stop, "w").close(); obs.wait(); oo = json.load(open(outj)); hits += sum(oo["argv_hits"].values()); sweeps_total += oo["sweeps"]
    chk("T2.1 polling observer catches secrets in argv of the OLD pattern (setpriv ... env -i NAME=value) — probabilistic, 40 runs", hits > 0, f"argv hits={hits} sweeps={sweeps_total}")
    stop = tempfile.mktemp(); outj = tempfile.mktemp()
    obs = subprocess.Popen([sys.executable, f"{HERE}/observer.py", stop, outj], env={"PATH": os.environ["PATH"], "OBS_NAMES": ",".join(NAMES), **D}); time.sleep(0.3)
    subprocess.run(["python3", "-c", "import time; time.sleep(0.5)", D["MJC_A_PASSWORD"]], capture_output=True)  # artificial long-lived argv exposure
    open(stop, "w").close(); obs.wait(); oo = json.load(open(outj))
    chk("T2.2 observer positive control: a process with a secret in argv for 0.5 s is detected deterministically", sum(oo["argv_hits"].values()) > 5, str(oo["argv_hits"]))
    st_old = tempfile.mktemp(prefix="strace-old-")
    subprocess.run(["strace", "-f", "-qq", "-e", "trace=execve", "-s", "8192", "-o", st_old, f"{HERE}/old-transport-control.sh"], env={"PATH": os.environ["PATH"], **D}, capture_output=True)
    old_txt = open(st_old).read(); chk("T2.3 strace (execve argv, deterministic) shows the secrets in the OLD pattern", D["MJC_A_PASSWORD"] in old_txt and D["MJC_PREVIEW_KEY"] in old_txt)
    os.remove(st_old)  # the control trace contains markers by design: never keep it
else:
    print("T2.1-T2.3 skipped (MJC_FAST=1, mutation run)")
st_new = tempfile.mktemp(prefix="strace-new-")
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env=with_allow(), strace=st_new)
new_txt = open(st_new).read(); n_exec = new_txt.count("execve(")
chk("T2.4 strace of the NEW chain (sandbox-run.sh -> unshare -> inner.sh -> setpriv -> launch.py -> probe): no secret value in ANY execve argv", rc == 0 and n_exec >= 10 and not any(v in new_txt for v in D.values()), f"rc={rc} execve calls traced={n_exec}")
if RESULTS and not any(v in new_txt for v in _RED): shutil.copy(st_new, f"{RESULTS}/strace-new-chain.txt")
os.remove(st_new)

print("== T2b system-wide execve tracing (eBPF/bpftrace): deterministic argv check of EVERY process on the machine, not only the traced tree ==")
def bpf_trace(action):
    """Runs `action()` while bpftrace records the argv of every execve on the machine. Returns (status, text). The text is kept in memory only."""
    bt = shutil.which("bpftrace")
    if not bt: return ("NOT RUN (bpftrace not installed)", "")
    for prog in ('tracepoint:syscalls:sys_enter_execve { printf("EXEC %d ", pid); join(args.argv); }', 'tracepoint:syscalls:sys_enter_execve { printf("EXEC %d ", pid); join(args->argv); }'):
        fd, outp = tempfile.mkstemp(prefix="bpf-"); os.close(fd)
        p = subprocess.Popen([bt, "-o", outp, "-e", prog], env={"PATH": os.environ["PATH"], "BPFTRACE_STRLEN": "200"}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        ready = False
        for _ in range(100):
            time.sleep(0.1)
            if p.poll() is not None: break
            subprocess.run(["/bin/true"]); txt = open(outp, errors="replace").read()
            if "EXEC" in txt: ready = True; break
        if not ready:
            p.kill(); p.wait(); os.remove(outp); continue
        action(); time.sleep(1.0)
        p.send_signal(signal.SIGINT); p.wait(timeout=30)
        txt = open(outp, errors="replace").read(); os.remove(outp)
        return ("ok", txt)
    return ("NOT RUN (bpftrace could not attach)", "")
st, txt = bpf_trace(lambda: subprocess.run([f"{HERE}/old-transport-control.sh"], env={"PATH": os.environ["PATH"], **D}, capture_output=True))
if st != "ok": print(f"T2.5 {st}")
else: chk("T2.5 system-wide eBPF execve trace catches the secrets in argv of the OLD pattern (detector valid)", any(v in txt for v in D.values()), f"execve events={txt.count('EXEC ')}")
st, txt = bpf_trace(lambda: run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "300"), carrier=rec(D), env=with_allow()))
if st != "ok": print(f"T2.6 {st}")
else: chk("T2.6 system-wide eBPF execve trace of the NEW chain (every process on the runner): no secret value in ANY argv", txt.count("EXEC ") >= 20 and not any(v in txt for v in _RED), f"execve events={txt.count('EXEC ')}")
del txt
print("== T3 the harness still authenticates through sandbox + gateway with credentials from its environment ==")
rc, out, err, o = run_sandbox(exec_args(f"{RUNNER}/node_modules/.bin/tsx", f"{SMOKE}/auth-smoke.mts"), carrier=rec(D), env=with_allow(), observe=True)
recs = [json.loads(l) for l in open(recfile) if l.strip()]
chk("T3.1 sign-in A, sign-in B, select, sign-out all succeed (unchanged lib.ts guards + supabase-js, TLS via the throwaway CA)", rc == 0 and '"signInA":"ok"' in out and '"signInB":"ok"' in out and '"select":"ok"' in out and '"signOut":"ok"' in out, out.strip()[-160:] + err[-200:])
chk("T3.2 the upstream received the A password inside the sign-in request BODY (the secret reached the environment-driven client)", any(r["path"] == "/auth/v1/token" and r["bodyContainsMark"] for r in recs))
chk("T3.3 the only upstream requests were the harness's endpoints, with the exact Host and no cookie", {r["path"] for r in recs} <= {"/auth/v1/token", "/auth/v1/logout", "/rest/v1/backups"} and all(r["host"] == HOST and not r["hasCookie"] for r in recs), str(sorted({r["path"] for r in recs})))
chk("T3.4 during the authenticating run no process ever had a secret in argv; tsx/esbuild children inherit the env but not the carrier", o["argv_hits"] == {} and not any("tsx" in k or "esbuild" in k for k in o["carrier_holders"]), json.dumps({"argv": o["argv_hits"], "carrier": sorted(o["carrier_holders"])}))

print("== T4 scanner still blocks leakage from output files and file names (via the pipe transport) ==")
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/leaker.mjs"), carrier=rec(D), env=with_allow())
outdir = f"{WORK}/out"
sc = subprocess.run([NODE, f"{TOOLS}/leak-scan.mjs", "--dir", outdir, "--secrets-stdin", "--require-names", ALLOW], input=rec(D), capture_output=True)
rep = sc.stdout.decode() + sc.stderr.decode()
chk("T4.1 a secret in a file CONTENT and one in a file NAME are found (exit 1)", sc.returncode == 1 and "exact-secret" in rep, f"rc={sc.returncode}")
chk("T4.2 the scanner report contains no secret value and shows the secret-named file only as a hash", not any(v in rep for v in D.values()) and "path-sha256:" in rep)
shutil.rmtree(WORK, ignore_errors=True); os.makedirs(f"{WORK}/clean"); open(f"{WORK}/clean/stdout.txt", "w").write("C1 PASS\nC7 PASS\n")
sc = subprocess.run([NODE, f"{TOOLS}/leak-scan.mjs", "--dir", f"{WORK}/clean", "--secrets-stdin", "--require-names", ALLOW], input=rec(D), capture_output=True)
chk("T4.3 a clean directory passes (exit 0)", sc.returncode == 0, sc.stdout.decode()[:100])
chk("T4.4 the scanner refuses to scan without the exact values (empty / incomplete stream, exit 2)", all(subprocess.run([NODE, f"{TOOLS}/leak-scan.mjs", "--dir", f"{WORK}/clean", "--secrets-stdin", "--require-names", ALLOW], input=i, capture_output=True).returncode == 2 for i in (b"", rec({"MJC_A_PASSWORD": "x" * 8}))))

print("== T5 fail-closed: launcher / transport / sandbox failures never run the command and never fall back ==")
def not_run(rc): return rc != 0 and not ran()
rc, *_ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec({**D, "MJC_EXTRA": "x1234567"}), env=with_allow()); chk("T5.1 unexpected name on the carrier → refused, command not started", not_run(rc), f"rc={rc}")
for label, car in [("empty carrier", b""), ("missing name (4 of 5)", rec({k: v for k, v in D.items() if k != "MJC_B_PASSWORD"})), ("duplicate name", rec(D) + rec({"MJC_A_PASSWORD": "dup-value-1"})), ("empty value", rec({**D, "MJC_A_PASSWORD": ""})), ("no trailing NUL", rec(D)[:-1]), ("unexpected name", rec({**D, "MJC_X": "y1234567"})), ("lower-case name", rec({"mjc_a_password": "x1234567"}))]:
    shutil.rmtree(WORK, ignore_errors=True)
    rc, out, err, _ = run_sandbox(["harness"], carrier=car, env=base_env({"MJC_RUN_MODE": "test"}))
    chk(f"T5.3 production harness mode refuses an invalid carrier ({label}): exit non-zero, harness never started (no stdout file), no secret on any stream", rc != 0 and not os.path.exists(f"{WORK}/out/stdout.txt") and not any(v in out + err for v in D.values()), f"rc={rc}")
rc, out, err, _ = run_sandbox(["harness"], carrier=None, env=base_env({"MJC_RUN_MODE": "test"}), stdin_file="/etc/hostname")
chk("T5.4 production harness mode refuses a regular FILE as the secret carrier (only pipes are accepted)", rc == 2 and "must be a pipe" in err, f"rc={rc}")
rc, out, err, _ = run_sandbox(["harness"], carrier=None, env=base_env({"MJC_RUN_MODE": "test"}))
chk("T5.5 production harness mode refuses /dev/null / a terminal-less empty stdin as carrier", rc == 2, f"rc={rc}")
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env=base_env({"MJC_TEST_ALLOW": ALLOW, "MJC_GATEWAY_TEST_MODE": "0"}))
chk("T5.6 the test-only `exec` mode refuses to run outside test mode (cannot be used to run arbitrary commands in production)", rc == 2 and not ran(), f"rc={rc}")
# launcher missing
broken = "/opt/mjc/tools-broken"; shutil.rmtree(broken, ignore_errors=True); shutil.copytree(TOOLS, broken); os.remove(f"{broken}/launch.py")
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env=with_allow(), tools=broken)
chk("T5.7 launcher missing/unusable → sandbox exits non-zero, command not started, no fallback to env -i / direct exec", not_run(rc), f"rc={rc}")
shutil.rmtree(broken, ignore_errors=True)
# launcher crashes (python3 fails to run the launcher)
broken = "/opt/mjc/tools-broken"; shutil.copytree(TOOLS, broken); open(f"{broken}/launch.py", "w").write("raise SystemExit(0)\n")  # exits 0 WITHOUT exec'ing anything
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env=with_allow(), tools=broken)
chk("T5.8 a launcher that exits without exec'ing the command: the command is NOT run by any other path", not ran(), f"rc={rc}")
shutil.rmtree(broken, ignore_errors=True)
# namespace creation fails
shim = tempfile.mkdtemp(prefix="shim-"); open(f"{shim}/unshare", "w").write("#!/bin/sh\nexit 1\n"); os.chmod(f"{shim}/unshare", 0o755); os.chmod(shim, 0o755)
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env={**with_allow(), "PATH": f"{shim}:{os.environ['PATH']}"})
chk("T5.9 namespace creation fails (unshare exits 1) → non-zero exit, command NOT run in the host namespace, no unrestricted fallback", not_run(rc), f"rc={rc}")
# gateway cannot start
longwork = "/run/mjc-" + "x" * 120
rc, out, err, _ = run_sandbox(exec_args(NODE, f"{REH}/probe.mjs", "100"), carrier=rec(D), env=base_env({"MJC_TEST_ALLOW": ALLOW}, work=longwork), work=longwork)
chk("T5.10 gateway cannot start → exit 3, command not started", rc == 3 and not os.path.exists(f"{longwork}/out/tmp/probe-ran"), f"rc={rc}")
shutil.rmtree(longwork, ignore_errors=True)
# isolation guard of inner.sh: running it outside the fresh pid/net namespaces must refuse BEFORE any mount/sysctl (tested inside a private mount namespace as a precaution)
shutil.rmtree(WORK, ignore_errors=True); os.makedirs(f"{WORK}/out", exist_ok=True)
hosts_before = open("/etc/hosts").read(); port_before = open("/proc/sys/net/ipv4/ip_unprivileged_port_start").read()
for label, pre in (("in the host namespaces (not pid 1, host interfaces)", ["unshare", "--mount", "--propagation", "private"]), ("as pid 1 of a fresh PID namespace but WITHOUT a private network namespace", ["unshare", "--mount", "--propagation", "private", "--pid", "--fork", "--mount-proc"])):
    p = subprocess.run([*pre, "bash", f"{TOOLS}/inner.sh"], env={"PATH": os.environ["PATH"], "MJC_TOOLS": TOOLS, "MJC_WORK_DIR": WORK, "MJC_HOST": HOST, "MJC_RUNNER": RUNNER, "MJC_NODE": NODE, "MJC_MODE_SANDBOX": "canary"}, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    chk(f"T5.11 inner.sh refuses to run {label}: exit 2 with the guard message", p.returncode == 2 and "refusing to run outside the sandbox" in p.stderr, f"rc={p.returncode} {p.stderr.strip()[:90]}")
chk("T5.12 the refused runs changed nothing on the host (/etc/hosts, ip_unprivileged_port_start, no new /home|/root tmpfs)", open("/etc/hosts").read() == hosts_before and open("/proc/sys/net/ipv4/ip_unprivileged_port_start").read() == port_before and not any(" /home " in l or " /root " in l for l in open("/proc/self/mountinfo")))
# production-mode canary failure is handled by the workflow (step 5) - see tests/test-step6-guards.sh and validate_workflow V16

print("== T6 static: there is exactly one way to start the harness and it goes through sandbox + launcher ==")
tools_txt = {f: open(f"{TOOLS}/{f}").read() for f in os.listdir(TOOLS) if f.endswith((".sh", ".py", ".mjs")) and not f.endswith(".test.mjs")}
users = [f for f, t in tools_txt.items() if "preview-cas-integration" in t or "node_modules/.bin/tsx" in t]
chk("T6.1 only inner.sh references the harness entry point", users == ["inner.sh"], str(users))
inner = tools_txt["inner.sh"]; chk("T6.2 inner.sh no longer builds secret `NAME=value` arguments (no `env -i` with secret names, no MJC_*PASSWORD/KEY expansions)", not any(x in inner for x in ("MJC_A_PASSWORD=", "MJC_B_PASSWORD=", "MJC_PREVIEW_KEY=", "$MJC_A_PASSWORD", "$MJC_PREVIEW_KEY", "$MJC_B_PASSWORD", "$MJC_A_EMAIL", "$MJC_B_EMAIL")))
chk("T6.3 no tool reads a secret from an ordinary file or writes one (no mktemp/tee/>secrets in tools)", not any(("mktemp" in t or "secrets.env" in t or "tee " in t) for f, t in tools_txt.items() if f in ("sandbox-run.sh", "inner.sh", "launch.py")))
chk("T6.5 inner.sh begins with the isolation guard (pid 1 + loopback-only) before any mount, sysctl or service start", inner.index("refusing to run outside the sandbox") < inner.index("mount ") and inner.index("loopback-only") < inner.index("ip_unprivileged_port_start"))
chk("T6.4 sandbox-run.sh propagates the namespace/launcher exit status (no `|| true`/fallback after unshare)", "RC=$?" in tools_txt["sandbox-run.sh"] and "|| true" not in tools_txt["sandbox-run.sh"].split("unshare")[1].split("set -e")[0])

print("== T7 launch.py unit tests ==")
LP = f"{TOOLS}/launch.py"
def lp(args, car=None, cwd=None, env=None, extra_fd=False):
    r, w = os.pipe() if car is not None else (None, None)
    xr, xw = os.pipe() if extra_fd else (None, None)
    p = subprocess.Popen(["python3", LP] + args, stdin=(r if r is not None else subprocess.DEVNULL), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or {"PATH": "/usr/bin:/bin", "LEAKME": "inherited"}, cwd=cwd, pass_fds=((xr,) if extra_fd else ()))
    if r is not None:
        os.close(r); os.write(w, car); os.close(w)
    o, e = p.communicate(); return p.returncode, o.decode(), e.decode()
ENV = ["--env", "PATH=/usr/bin:/bin", "--env", "A=1"]
rc, o, e = lp(["--fd", "0", "--allow", ALLOW, "--require-all", *ENV, "--", "/usr/bin/env"], car=rec(D))
envout = dict(l.split("=", 1) for l in o.splitlines() if "=" in l)
chk("T7.1 valid carrier: command gets exactly the --env values plus the five secrets (nothing inherited: LEAKME absent)", rc == 0 and envout == {**D, "PATH": "/usr/bin:/bin", "A": "1"}, str(sorted(envout)))
PYB = shutil.which("python3")
fdlist = lp(["--fd", "0", "--allow", "MJC_A_PASSWORD", *ENV, "--", PYB, "-c", "import os;print(sorted(int(x) for x in os.listdir('/proc/self/fd')));print(os.readlink('/proc/self/fd/0'))"], car=rec({"MJC_A_PASSWORD": "pw-1234567"}), extra_fd=True)
chk("T7.2 the command inherits only fds 0-2 even though the caller passed an extra descriptor (carrier and strays closed; the 4th is the directory listing itself) and stdin is /dev/null", fdlist[0] == 0 and fdlist[1].split("\n")[0] == "[0, 1, 2, 3]" and fdlist[1].split("\n")[1] == "/dev/null", fdlist[1].replace("\n", "|"))
import socket
a, b = socket.socketpair(); a.sendall(rec({"MJC_A_PASSWORD": "pw-1234567"})); a.close()
p = subprocess.run(["python3", LP, "--fd", "0", "--allow", "MJC_A_PASSWORD", *ENV, "--", "/usr/bin/env"], stdin=b, capture_output=True); b.close()
chk("T7.3 a socket as carrier is refused", p.returncode == 2 and b"not a pipe" in p.stderr)
p = subprocess.run(["python3", LP, "--fd", "0", "--allow", "MJC_A_PASSWORD", *ENV, "--", "/usr/bin/env"], stdin=open("/etc/hostname", "rb"), capture_output=True)
chk("T7.4 a regular file as carrier is refused", p.returncode == 2 and b"not a pipe" in p.stderr)
for label, car, extra in [("unknown name", rec({"X": "y1234567"}), []), ("duplicate", rec({"MJC_A_PASSWORD": "a1234567"}) * 2, []), ("empty value", b"MJC_A_PASSWORD=\0", []), ("no NUL", b"MJC_A_PASSWORD=abcdefgh", []), ("empty", b"", []), ("oversized", b"MJC_A_PASSWORD=" + b"x" * 70000 + b"\0", [])]:
    rc, o, e = lp(["--fd", "0", "--allow", "MJC_A_PASSWORD", *ENV, "--", "/usr/bin/env"], car=car)
    chk(f"T7.5 {label} → exit 2, command not executed, no value echoed", rc == 2 and o == "" and "abcdefgh" not in e + o and "a1234567" not in e + o, f"rc={rc}")
rc, o, e = lp(["--fd", "0", "--allow", "MJC_A_PASSWORD,MJC_B_PASSWORD", "--require-all", *ENV, "--", "/usr/bin/env"], car=rec({"MJC_A_PASSWORD": "a1234567"}))
chk("T7.6 --require-all: a missing name is refused", rc == 2 and "missing" in e)
rc, o, e = lp(["--fd", "0", "--allow", "MJC_A_PASSWORD", "--env", "MJC_A_PASSWORD=leak", "--", "/usr/bin/env"], car=rec({"MJC_A_PASSWORD": "a1234567"}))
chk("T7.7 a secret name given on the command line (--env) is refused", rc == 2)
rc, o, e = lp(["--", "env"]); chk("T7.8 relative command path is refused", rc == 2)
rc, o, e = lp(["--allow", "MJC_A_PASSWORD", "--", "/usr/bin/env"]); chk("T7.9 --allow without --fd is refused", rc == 2)
tmpd = tempfile.mkdtemp(); os.chmod(tmpd, 0o777); os.symlink("/etc/hostname", f"{tmpd}/o.txt")
rc, o, e = lp([*ENV, "--stdout", f"{tmpd}/o.txt", "--", "/usr/bin/env"]); chk("T7.10 an output path that is a symlink is not followed (O_NOFOLLOW)", rc == 2)
rc, o, e = lp([*ENV, "--stdout", f"{tmpd}/out1", "--stderr", f"{tmpd}/err1", "--", "/usr/bin/env"]); chk("T7.11 stdout/stderr files are created with mode 0600", rc == 0 and oct(os.stat(f"{tmpd}/out1").st_mode & 0o777) == "0o600")
rc, o, e = lp([*ENV, "--", "/nonexistent/binary"]); chk("T7.12 exec failure exits 2 (fail closed)", rc == 2)

stub.send_signal(signal.SIGTERM)
print(f"\n{sum(res)} passed, {len(res)-sum(res)} failed")
shutil.rmtree(pki, ignore_errors=True); shutil.rmtree(WORK, ignore_errors=True)
sys.exit(0 if all(res) else 1)
