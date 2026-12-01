#!/usr/bin/env python3
"""Phase 5.29.9 chain SETUP ONLY (taken verbatim from the Phase 5.29.7 smoke test up to its first test; markers now carry a runtime seed).
Phase 5.29.7 runner smoke test of the secret transport (derived from the Phase 5.29.1 corrective suite secret_transport_tests.py).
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
_SEED = os.environ["MJC_CHAIN_SEED"]
D = {n: "FAKE" + "_" + n[4:] + "_MARKER_" + str(5000 + 299) + "_" + _SEED + "_Z" for n in ("MJC_A_EMAIL", "MJC_A_PASSWORD", "MJC_B_EMAIL", "MJC_B_PASSWORD", "MJC_PREVIEW_KEY")}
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

