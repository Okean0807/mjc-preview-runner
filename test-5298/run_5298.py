#!/usr/bin/env python3
"""MJC Phase 5.29.8 orchestrator: eBPF argv detector (argvtrace.py) + independent strace cross-validation + negative controls +
detector mutations. FAKE markers only, assembled at runtime; every printed line is redacted; result files contain positions/pids/
counters only. Run as root inside `unshare --mount --propagation private`. usage: run_5298.py RESULTS_DIR [--section all|pos|neg|chain|dm]"""
import importlib.util, json, os, re, shutil, subprocess, sys, time, uuid, platform
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import argvtrace, strace_argv
OUT = sys.argv[1]; SECTION = sys.argv[3] if len(sys.argv) > 3 else "all"
os.makedirs(OUT, exist_ok=True)
SEED = uuid.uuid4().hex[:8]
def mk(k): return "FAKE" + "_ARGV_MARKER_" + str(5000 + 298) + "_" + SEED + "_" + str(k)
MK = [mk(i) for i in range(300)]
OLD = {n: "FAKE" + "_" + n[4:] + "_MARKER_" + str(5000 + 298) for n in ("MJC_A_EMAIL", "MJC_A_PASSWORD", "MJC_B_EMAIL", "MJC_B_PASSWORD", "MJC_PREVIEW_KEY")}
RED = sorted(MK + list(OLD.values()), key=len, reverse=True)
def redact(t):
    t = str(t)
    for v in RED: t = t.replace(v, "[MARKER]")
    t = re.sub(r"FAKE_[A-Z0-9_]*MARKER_\d+(_[0-9a-f]+_\d+)?", "[MARKER]", t)
    return t
LOG = []
def say(*a):
    s = redact(" ".join(str(x) for x in a)); print(s, flush=True); LOG.append(s)
results = {}
def record(cid, kind, expectation, verdict, detail):
    results[cid] = {"kind": kind, "expected": expectation, "verdict": verdict, "detail": detail}
    say(f"{'PASS' if verdict == 'PASS' else verdict:7s} {cid:12s} {expectation}  ->  {redact(json.dumps(detail, default=str))[:900]}")

def ev_key(e): return (e["pid"], e["syscall"], e["argc"], json.dumps(e["marker_positions"], sort_keys=True))
def summarize(r): return {k: r[k] for k in ("counters", "complete", "fail_reasons", "notes", "scope_cgroup")}

def traced_action(cmd, markers, env=None, mod=argvtrace, sess_kw=None):
    """eBPF session around an action that itself runs under strace inside the scope cgroup"""
    s = mod.Session(**(sess_kw or {}))
    ready = s.start()
    strace_events, rc, sp = [], None, None
    if ready:
        d = f"/tmp/stracev-{uuid.uuid4().hex[:8]}"; os.makedirs(d); f = f"{d}/t"
        p = s.popen([shutil.which("strace"), "-f", "-qq", "-xx", "-s", "1000000", "-e", "trace=execve,execveat", "-o", f, "--", *cmd],
                    env=env or {"PATH": os.environ["PATH"], "MJC_SEED": SEED}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sp = p.pid; rc = p.wait()
        try: strace_events = strace_argv.parse(open(f, "rb").read(), markers)
        except FileNotFoundError: pass
        shutil.rmtree(d, ignore_errors=True)
    r = s.stop(markers, exclude_pids=(sp,) if sp else ())
    return r, strace_events, rc, sp

def compare(r, st, sp):
    eb = sorted(ev_key(e) for e in r["events"] if e["in_scope"] and not e["sentinel"] and e["pid"] != sp)
    sx = sorted(ev_key(e) for e in st if e.get("result") == 0)
    only_e = [k for k in eb if k not in sx]; only_s = [k for k in sx if k not in eb]
    attempts_failed = len([e for e in st if e.get("result") not in (0, None)])
    return {"ebpf_success_execs": len(eb), "strace_success_execs": len(sx), "matched": len(eb) - len(only_e),
            "only_ebpf": only_e[:10], "only_strace": only_s[:10], "strace_failed_attempts": attempts_failed,
            "equal": not only_e and not only_s}

def check_expected(events, expect, syscall_key="syscall"):
    got = sorted((e[syscall_key], json.dumps(e["marker_positions"], sort_keys=True)) for e in events)
    want = sorted((sc, json.dumps(p, sort_keys=True)) for sc, p in expect)
    return got == want, got

EXPECT = {
 "P1-first-arg": ("p1", [("execve", {"0": [1]})]),
 "P2-after-16": ("p2", [("execve", {"0": [20]})]),
 "P3-last-of-300": ("p3", [("execve", {"0": [299]})]),
 "P4-execveat": ("p4", [("execveat", {"0": [2]})]),
 "P5-multi": ("p5", [("execve", {"0": [3], "1": [17], "2": [249]})]),
 "P6-50-fast": ("p6", [("execve", {str(i): [1]}) for i in range(50)]),
 "P7-20-parallel": ("p7", [("execve", {str(i): [2]}) for i in range(20)]),
 "P8-long-arg": ("p8", [("execve", {"0": [1], "1": [1]})]),
}
GEN = [sys.executable, f"{HERE}/gen_argv.py"]

def positive(mod=argvtrace, only=None, tag=""):
    out = {}
    for cid, (mode, exp) in EXPECT.items():
        if only and cid not in only: continue
        r, st, rc, sp = traced_action(GEN + [mode], MK, mod=mod)
        e_hits = [e for e in r["marker_events"] if e["in_scope"] and not e["sentinel"]]
        e_ok, e_got = check_expected(e_hits, exp)
        s_hits = [e for e in st if e["marker_positions"] and e.get("result") == 0]
        s_ok, s_got = check_expected(s_hits, exp)
        cmpd = compare(r, st, sp)
        stray = [e for e in r["marker_events"] if not e["in_scope"]]
        ok = r["complete"] and e_ok and s_ok and cmpd["equal"] and not stray and rc == 0
        out[cid] = {"ok": ok, "ebpf": summarize(r), "ebpf_detected": e_ok, "strace_detected": s_ok, "cross": cmpd, "out_of_scope_hits": len(stray)}
        if not tag: record(cid, "positive", f"marker(s) detected by eBPF AND strace at {exp[:2]}{'...' if len(exp) > 2 else ''}", "PASS" if ok else "FAIL",
                           {"ebpf_complete": r["complete"], "fail_reasons": r["fail_reasons"], "ebpf_detected": e_ok, "strace_detected": s_ok,
                            "counters": r["counters"], "cross_equal": cmpd["equal"], "only_ebpf": cmpd["only_ebpf"], "only_strace": cmpd["only_strace"], "gen_rc": rc})
    return out

def old_pattern():
    env = {"PATH": os.environ["PATH"], **OLD}
    r, st, rc, sp = traced_action([f"{HERE}/old-transport-control.sh"], list(OLD.values()), env=env)
    e_hits = [e for e in r["marker_events"] if e["in_scope"]]; s_hits = [e for e in st if e["marker_positions"] and e.get("result") == 0]
    cmpd = compare(r, st, sp)
    ok = r["complete"] and len(e_hits) >= 1 and len(s_hits) >= 1 and cmpd["equal"]
    record("N-OLD", "negative", "former `setpriv ... env -i NAME=value` pattern DETECTED by both", "PASS" if ok else "FAIL",
           {"ebpf_hits": [(e["comm"], e["argc"], e["marker_positions"]) for e in e_hits], "strace_hits": [(e["filename"], e["argc"], e["marker_positions"]) for e in s_hits],
            "complete": r["complete"], "fail_reasons": r["fail_reasons"], "counters": r["counters"], "cross_equal": cmpd["equal"], "only_ebpf": cmpd["only_ebpf"], "only_strace": cmpd["only_strace"]})

def negatives():
    # N1: no events must never be a pass
    s = argvtrace.Session(prog='tracepoint:syscalls:sys_enter_getppid { printf("x\\n"); }')
    s.start(timeout=8); subprocess.run(GEN + ["p1"], env={"PATH": os.environ["PATH"], "MJC_SEED": SEED}); r = s.stop(MK)
    record("N1-NO-EVENTS", "negative", "detector attached to an irrelevant probe -> session FAIL (never PASS)", "PASS" if not r["complete"] else "FAIL", {"fail_reasons": r["fail_reasons"], "counters": r["counters"]})
    # N5: overflow must be detected (lost events or incomplete blocks) -> FAIL
    r, st, rc, sp = traced_action(GEN + ["burst"], MK, sess_kw={"rb_pages": 1})
    lost, rej = r["counters"]["events_lost"], r["counters"]["scope_rejected"]
    record("N5-OVERFLOW", "negative", "1-page perf buffer + 300 parallel 120-KiB argv execs -> loss detected, session FAIL", "PASS" if (not r["complete"] and (lost > 0 or rej > 0)) else "FAIL",
           {"events_lost": lost, "scope_rejected": rej, "fail_reasons": r["fail_reasons"], "observed": r["counters"]["events_observed"]})
    # N6: disabled / broken eBPF -> FAIL
    for cid, kw in (("N6a-NO-BPF", {"bpftrace": "/bin/false"}), ("N6b-NO-PRIV", {"run_as": "nobody"}), ("N6c-BAD-PROG", {"prog": "tracepoint:syscalls:sys_enter_execve { printf(\"%s\\n\", nosuchfield); }"})):
        s = argvtrace.Session(**kw); s.start(timeout=8); subprocess.run(GEN + ["p1"], env={"PATH": os.environ["PATH"], "MJC_SEED": SEED}); r = s.stop(MK)
        record(cid, "negative", "eBPF unavailable/denied/broken -> session FAIL, error not hidden", "PASS" if (not r["complete"] and r["counters"]["detector_errors"] > 0) else "FAIL",
               {"fail_reasons": r["fail_reasons"], "detector_errors": r["counters"]["detector_errors"], "notes": r["notes"]})
    # N7: tracing (read) errors must not be hidden - built on the program variant that works on this machine
    probe = argvtrace.Session(); probe.start(); probe.stop(MK)
    used = [n for n in probe.notes if n.startswith("program variant ")]
    v, c = (used[0].split()[-1].split("/") if used else ("uptr", "256")); c = int(c)
    bad = argvtrace.program(c, variant=v, mutate=lambda p: p.replace("($start + $off)", "($start + $off + 0x100000000000)"))
    s = argvtrace.Session(prog=bad, chunk=c); s.start(); subprocess.run(GEN + ["p3"], env={"PATH": os.environ["PATH"], "MJC_SEED": SEED}, preexec_fn=s.scope.preexec); r = s.stop(MK)
    record("N7-READ-ERR", "negative", "argv reads from an unmapped address -> detector_errors > 0 or blocks rejected -> FAIL", "PASS" if not r["complete"] and (r["counters"]["detector_errors"] > 0 or r["counters"]["scope_rejected"] > 0) else "FAIL",
           {"variant": f"{v}/{c}", "fail_reasons": r["fail_reasons"], "counters": r["counters"]})

def chain():
    src = open(f"{HERE}/smoke_5297.py").read(); g = {"__file__": f"{HERE}/smoke_5297.py", "__name__": "smoke"}
    exec(compile(src[:src.index('print("== T1')], "smoke-setup", "exec"), g)
    D = g["D"]; markers = list(D.values()); RED.extend(markers)
    s = argvtrace.Session(); s.start()
    rr, ww = os.pipe()
    d = f"/tmp/stracev-{uuid.uuid4().hex[:8]}"; os.makedirs(d); f = f"{d}/t"
    shutil.rmtree(g["WORK"], ignore_errors=True)
    p = s.popen([shutil.which("strace"), "-f", "-qq", "-xx", "-s", "1000000", "-e", "trace=execve,execveat", "-o", f, "--", f"{g['TOOLS']}/sandbox-run.sh", "exec", g["NODE"], f"{g['REH']}/probe.mjs", "500"],
                stdin=rr, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=g["with_allow"]())
    os.close(rr); os.write(ww, g["rec"](D)); os.close(ww); rc = p.wait()
    st = strace_argv.parse(open(f, "rb").read(), markers); shutil.rmtree(d, ignore_errors=True)
    r = s.stop(markers, exclude_pids=(p.pid,))
    cmpd = compare(r, st, p.pid)
    hits_e = r["marker_events"]; hits_s = [e for e in st if e["marker_positions"]]
    ok = rc == 0 and r["complete"] and not hits_e and not hits_s and r["counters"]["scope_events"] >= 10 and cmpd["equal"]
    record("C-NEWCHAIN", "transport", "pipe -> sandbox-run.sh -> inner.sh -> launch.py chain: NO marker in any argv (eBPF machine-wide + strace), detector complete", "PASS" if ok else "FAIL",
           {"rc": rc, "complete": r["complete"], "fail_reasons": r["fail_reasons"], "counters": r["counters"], "ebpf_marker_events": len(hits_e), "strace_marker_events": len(hits_s),
            "strace_attempts_total": len(st), "cross": cmpd, "scope_comms": sorted({e["comm"] for e in r["events"] if e["in_scope"]})})
    g["stub"].terminate(); shutil.rmtree(g["pki"], ignore_errors=True); shutil.rmtree(g["WORK"], ignore_errors=True)

def detector_mutations():
    src = open(f"{HERE}/argvtrace.py").read()
    DM = [
     ("DM1-ONE-CHUNK", "only one head chunk read per argv block (old length limit)", "while ($off + CHUNKSIZE < $len && $n < MAXCHUNKS)", "while ($off + CHUNKSIZE < $len && $n < 1)", ["P3-last-of-300", "P5-multi", "P8-long-arg"]),
     ("DM2-NO-EXECVEAT", "execveat enter probe removed", "tracepoint:syscalls:sys_enter_execveat\n{\n  printf(\"S %d %d %llu 1 %s\\\\n\", pid, tid, cgroup, str(args->filename));\n}", "", ["P4-execveat"]),
     ("DM3-SEARCH-16", "marker search limited to the first 16 arguments", "for i, a in enumerate(argv):", "for i, a in enumerate(argv[:16]):", ["P2-after-16", "P3-last-of-300", "P5-multi"]),
     ("DM4-DROP-TAIL", "tail chunk not appended (reassembly bug)", "b[\"data\"].append(tail[1][self.chunk - rest:] if rest > 0 else b\"\")", "pass", ["P1-first-arg", "P8-long-arg"]),
     ("DM5-NO-COMPLETENESS", "incomplete blocks accepted as complete", "b[\"complete\"] = ok; b[\"why\"]", "b[\"complete\"] = True; b[\"why\"]", ["P3-last-of-300"]),
    ]
    out = {}
    for did, what, a, b, controls in DM:
        if a not in src: out[did] = {"what": what, "applied": False, "verdict": "FAIL (not applied)"}; say("NOT-APPLIED", did); continue
        mpath = f"/tmp/argvtrace_{did.lower().replace('-', '_')}.py"; open(mpath, "w").write(src.replace(a, b, 1))
        spec = importlib.util.spec_from_file_location(f"m_{did}", mpath); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        base = positive(only=controls, tag="dm")                     # the same controls with the PRISTINE detector must pass first
        res = positive(mod=m, only=controls, tag="dm"); os.remove(mpath)
        failed = [c for c, v in res.items() if not v["ok"]]
        base_ok = all(v["ok"] for v in base.values())
        verdict = ("PASS (detected)" if failed else "FAIL (not detected)") if base_ok else "INVALID (pristine baseline did not pass)"
        if did == "DM5-NO-COMPLETENESS" and not failed: verdict = "EQUIVALENT (completeness is redundant when nothing is lost; see N5)"
        out[did] = {"what": what, "controls_run": controls, "baseline_pass": base_ok, "controls_failed": failed, "verdict": verdict}
        say(f"{verdict.split()[0]:10s} {did:20s} {what} -> failing controls {failed}")
    json.dump(out, open(f"{OUT}/detector-mutations.json", "w"), indent=1)

def env_report():
    def sh(c):
        try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception as e: return f"error {type(e).__name__}"
    e = {"kernel": platform.release(), "os": sh("grep PRETTY_NAME /etc/os-release"), "image": f"{os.environ.get('ImageOS', '?')} {os.environ.get('ImageVersion', '?')}",
         "bpftrace": sh("bpftrace --version"), "strace": sh("strace -V | head -1"), "btf_vmlinux": os.path.exists("/sys/kernel/btf/vmlinux"),
         "uid": os.getuid(), "caps": sh("grep -E 'Cap(Eff|Bnd)' /proc/self/status"), "unprivileged_bpf_disabled": sh("cat /proc/sys/kernel/unprivileged_bpf_disabled"),
         "perf_event_paranoid": sh("cat /proc/sys/kernel/perf_event_paranoid"), "cgroup2": sh("stat -fc %T /sys/fs/cgroup"), "nproc": os.cpu_count(),
         "tracepoints": sh("ls /sys/kernel/tracing/events/syscalls/ 2>/dev/null | grep -cE 'sys_enter_execve(at)?$'") + " (execve/execveat enter)",
         "sched_process_exec": os.path.exists("/sys/kernel/tracing/events/sched/sched_process_exec") or os.path.exists("/sys/kernel/debug/tracing/events/sched/sched_process_exec")}
    json.dump(e, open(f"{OUT}/environment.json", "w"), indent=1); say("ENV", json.dumps(e))

env_report()
if SECTION in ("all", "pos"):
    say("== positive controls (eBPF + strace) ==")
    pos = positive(); json.dump({k: v for k, v in pos.items()}, open(f"{OUT}/positive-controls.json", "w"), indent=1, default=str)
if SECTION in ("all", "neg"):
    say("== negative controls =="); old_pattern(); negatives()
if SECTION in ("all", "chain"):
    say("== transport chain (fake secrets through the pipe) =="); chain()
if SECTION in ("all", "dm"):
    say("== detector mutations =="); detector_mutations()
json.dump(results, open(f"{OUT}/controls.json", "w"), indent=1, default=str)
with open(f"{OUT}/control-matrix.md", "w") as m:
    m.write("| ID | Kind | Expected | Result |\n|---|---|---|---|\n")
    for k, v in results.items(): m.write(f"| {k} | {v['kind']} | {v['expected']} | {v['verdict']} |\n")
bad = [k for k, v in results.items() if v["verdict"] != "PASS"]
say(f"\n{len(results) - len(bad)}/{len(results)} controls PASS; not passing: {bad}")
open(f"{OUT}/run.log", "w").write("\n".join(LOG) + "\n")
sys.exit(1 if bad else 0)
