#!/usr/bin/env python3
"""MJC Phase 5.29.9 orchestrator: libbpf exec argv detector (argvexec) + independent strace cross-validation (3-layer argv model)
+ negative controls with VALIDITY proofs + detector mutations gated on a passing baseline + fake-secret transport chain.
FAKE markers only (assembled at runtime from a per-run seed); every printed line is redacted; result files contain ids, pids,
paths, counters and marker POSITIONS only. Run as root inside `unshare --mount --propagation private`.
usage: run_5299.py RESULTS_DIR BUILD_DIR PLAN     PLAN = run1 | run2 | local"""
import hashlib, json, os, platform, re, shutil, stat, subprocess, sys, tempfile, time, uuid
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import argvexec as AX, strace_exec, crossval, markers

OUT, BUILD, PLAN = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(OUT, exist_ok=True)
for d in ("sessions", "crossval"): os.makedirs(f"{OUT}/{d}", exist_ok=True)
SEED = uuid.uuid4().hex[:8]; W = markers.width(SEED)
MK = {i: markers.mk(SEED, i) for i in range(100)}
MATCH = markers.Matcher(MK, [markers.family_prefix(SEED)])
_OLDP = "FAKE" + "_OLDPATTERN_MARKER_" + str(5000 + 299) + "_" + SEED + "_K"
OLD = {"MJC_A_PASSWORD": _OLDP + "0001_Z", "MJC_PREVIEW_KEY": _OLDP + "0002_Z"}
OLDMATCH = markers.Matcher({"A": OLD["MJC_A_PASSWORD"], "K": OLD["MJC_PREVIEW_KEY"]}, [_OLDP])
STRACE = shutil.which("strace") or "/usr/bin/strace"
GEN = [sys.executable, f"{HERE}/gen_argv_5299.py"]
GEN_ENV = {"PATH": os.environ["PATH"], "MJC_SEED": SEED}
RED = sorted(list(MK.values()) + list(OLD.values()), key=len, reverse=True)
_RX = re.compile(r"FAKE_[A-Z0-9_]*MARKER_\d+[A-Za-z0-9_]*")

def redact(t):
    t = str(t)
    for v in RED: t = t.replace(v, "[MARKER]")
    return _RX.sub("[MARKER]", t)

LOG, RESULTS = [], {}
def say(*a):
    s = redact(" ".join(str(x) for x in a)); print(s, flush=True); LOG.append(s)

def dump(path, obj):
    txt = redact(json.dumps(obj, indent=1, default=str))
    open(f"{OUT}/{path}", "w").write(txt)

def record(cid, kind, expected, verdict, detail):
    RESULTS[cid] = {"kind": kind, "expected": expected, "verdict": verdict, "detail": detail}
    say(f"{verdict:10s} {cid:24s} {expected}  ->  {json.dumps(detail, default=str)[:700]}")

def canon(p): return json.dumps(p, sort_keys=True)

def session_summary(r):
    return {"complete": r["complete"], "fail_reasons": r["fail_reasons"], "entry": r.get("entry"), "prog_stats": r.get("prog_stats"),
            "counters": r["counters"], "records": r["records"], "stats": r["stats"],
            "loader_rc": r["loader_rc"], "obj": r["obj"], "mut": r["mut"], "fault": r["fault"], "fault_idx": r["fault_idx"], "rb_bytes": r["rb_bytes"], "stall_ms": r["stall_ms"]}

def save_session(cid, r):
    pub = AX.public(r); pub.pop("_stderr_all", None)
    dump(f"sessions/{cid}.json", pub)

def run_dir():
    base = "/run" if os.access("/run", os.W_OK) else None
    return tempfile.mkdtemp(prefix="mjc5299-st-", dir=base)          # 0700, tmpfs on the runner

def traced(cmd, matcher, env, sess_kw=None, stdin=None, carrier=None, capture=False):
    """eBPF session around an action that runs under strace inside the session scope"""
    s = AX.Session(BUILD, **(sess_kw or {}))
    st, rc, sp, problems, out = [], None, None, 0, b""
    if s.start():
        d = run_dir(); f = f"{d}/t"
        try:
            rr = ww = None
            if carrier is not None: rr, ww = os.pipe()
            p = s.popen(strace_exec.cmd(STRACE, f) + cmd, env=env, stdin=rr if rr is not None else subprocess.DEVNULL,
                        stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            sp = p.pid
            if rr is not None:
                os.close(rr)
                try: os.write(ww, carrier)
                except BrokenPipeError: pass
                os.close(ww)
            try: out, _ = p.communicate(timeout=300)
            except subprocess.TimeoutExpired: p.kill(); out, _ = p.communicate()
            rc = p.returncode
            try:
                raw = open(f, "rb").read(); st, problems = strace_exec.parse(raw); del raw
            except FileNotFoundError: problems = -1
        finally:
            shutil.rmtree(d, ignore_errors=True)                         # the trace holds argv values: never kept
    r = s.stop(matcher, harness_tids=(sp,) if sp else ())
    r["_stderr_all"] = list(s._err)
    return r, st, rc, sp, problems, (out or b"")

def scope_hits(r):
    return sorted((e["syscall"], canon(e["marker_positions"])) for e in r["events"] if e["in_scope"] and not e["sentinel"] and e["marker_positions"])

def stray_hits(r):
    return [e["comm"] for e in r["events"] if not e["in_scope"] and e["marker_positions"]]

def strace_hits(st, matcher):
    out = []
    for s in st:
        if s.get("ret") == 0:
            p, _ = matcher.scan(s["argv"] or [])
            if p: out.append((s["syscall"], canon(p)))
    return sorted(out)

# ------------------------------------------------------------------ positive controls
def exp_p8():
    return [("execve", {"0": [[1, 4076]], "1": [[1, 8187]], "2": [[1, 12288 - W - 5]]}), ("execve", {"3": [[2, 0]]})]
EXPECT = {
    "P1-FIRST-ARG": ("p1", "marker in argv[1] (first argument)", [("execve", {"0": [[1, 0]]})]),
    "P2-AFTER-16": ("p2", "marker at argv[20] of 41", [("execve", {"0": [[20, 0]]})]),
    "P3-LONG-ARGV-LAST": ("p3", "300 args (~13 KiB, 4 chunks), marker in the LAST argument", [("execve", {"0": [[299, 0]]})]),
    "P4-EXECVEAT": ("p4", "fexecve -> execveat(fd, \"\", AT_EMPTY_PATH), marker at argv[2]", [("execveat", {"0": [[2, 0]]})]),
    "P5-MULTI": ("p5", "5 markers: argv[3], [17], [249] and two inside argv[100]", [("execve", {"0": [[3, 0]], "1": [[17, 0]], "2": [[249, 0]], "3": [[100, 3]], "4": [[100, 3 + W + 3]]})]),
    "P6-50-SHORT-LIVED": ("p6", "50 sequential short-lived (ms) processes, one marker each", [("execve", {str(i): [[1, 0]]}) for i in range(50)]),
    "P7-20-PARALLEL": ("p7", "20 parallel processes, one marker each", [("execve", {str(i): [[2, 0]]}) for i in range(20)]),
    "P8-CHUNK-BORDERS": ("p8", "markers straddling / starting at / ending at 4096-byte chunk borders; argument boundary on a chunk border", exp_p8()),
    "P9-BURST-100x32K": ("p9", "100 parallel execs with ~32 KiB argv each (8 chunks), marker at argv[9]", [("execve", {str(i): [[9, 0]]}) for i in range(100)]),
}

def positive(cid, obj="argvexec.bpf.o", mut=(), rec=True, entry=None):
    mode, what, exp = EXPECT[cid]
    r, st, rc, sp, probs, _ = traced(GEN + [mode], MATCH, GEN_ENV, sess_kw={"obj": obj, "mut": mut, "entry": entry})
    cv = crossval.compare(r, st, MATCH, launcher_tids=(sp,) if sp else ())
    want = sorted((sc, canon(p)) for sc, p in exp)
    eh, sh, stray = scope_hits(r), strace_hits(st, MATCH), stray_hits(r)
    e_ok, s_ok = eh == want, sh == want
    ok = r["complete"] and e_ok and s_ok and cv["equal"] and rc == 0 and probs == 0 and not stray
    detail = {"entry": r.get("entry"), "ebpf_detected_as_expected": e_ok, "strace_detected_as_expected": s_ok, "crossval_equal": cv["equal"],
              "crossval_pairs": cv["pairs"], "crossval_agree": cv["agree"], "crossval_disagreements": len(cv["disagreements"]),
              "only_ebpf": len(cv["only_ebpf"]), "only_strace": len(cv["only_strace"]), "failed_attempt_pairs": cv["failed_attempt_pairs"],
              "generator_rc": rc, "strace_parse_problems": probs, "out_of_scope_marker_hits": len(stray),
              "expected_marker_events": len(want), "ebpf_marker_events": len(eh), "strace_marker_events": len(sh),
              "missing_in_ebpf": len([x for x in want if x not in eh]), "missing_in_strace": len([x for x in want if x not in sh]),
              "session": session_summary(r)}
    if rec:
        record(cid, "positive", what + " -> detected by eBPF AND strace with exact positions and syscall type", "PASS" if ok else "FAIL", detail)
        dump(f"crossval/{cid}.json", cv); save_session(cid, r)
    AX.forget(r)
    return ok, detail

# ------------------------------------------------------------------ syscall-entry mechanism calibration (run 1 showed misses)
CALIB = ["P4-EXECVEAT", "P6-50-SHORT-LIVED", "P7-20-PARALLEL"]
def calibrate():
    """A-PRIORI preference order fentry -> rawtp -> tp (AX.ENTRIES). Every mechanism is measured on the same calibration controls;
    the first one whose controls ALL pass (complete linkage, no misses, strace agreement) is used for everything else.
    All measurements are reported; nothing is selected silently."""
    usable, out = [], {}
    for mech in AX.ENTRIES:
        res = {c: positive(c, rec=False, entry=mech) for c in CALIB}
        ok = all(v[0] for v in res.values())
        out[mech] = {"usable": ok, "controls": {c: {"pass": v[0], "fail_reasons": v[1]["session"]["fail_reasons"], "unmatched_in_scope": v[1]["session"]["stats"]["scope_unmatched"],
                                                    "counters": v[1]["session"]["counters"], "prog_stats": v[1]["session"]["prog_stats"],
                                                    "crossval_equal": v[1]["crossval_equal"], "ebpf_detected_as_expected": v[1]["ebpf_detected_as_expected"]} for c, v in res.items()}}
        RESULTS[f"D-ENTRY-{mech}"] = {"kind": "diagnostic", "expected": f"syscall entry/exit via {mech}: calibration controls {CALIB} pass", "verdict": "USABLE" if ok else "NOT USABLE", "detail": out[mech]}
        say(f"{'USABLE' if ok else 'NOT USABLE':10s} D-ENTRY-{mech:16s} " + json.dumps({c: (v['pass'], v['unmatched_in_scope'], [(p['program'], p['run_cnt'], p['recursion_misses']) for p in (v['prog_stats'] or [])]) for c, v in out[mech]['controls'].items()})[:1200])
        if ok: usable.append(mech)
    sel = usable[0] if usable else None
    AX.DEFAULT_ENTRY = sel or "fentry"
    RESULTS["ENTRY-MECHANISM"] = {"kind": "selection", "expected": "at least one syscall entry/exit mechanism links every exec on this kernel",
                                  "verdict": "PASS" if sel else "FAIL", "detail": {"a_priori_order": list(AX.ENTRIES), "usable": usable, "selected": sel,
                                  "used_for_all_following_controls": AX.DEFAULT_ENTRY}}
    say(f"{'PASS' if sel else 'FAIL':10s} ENTRY-MECHANISM          selected={sel} usable={usable} (a-priori order {list(AX.ENTRIES)})")
    dump("entry-calibration.json", out)

# ------------------------------------------------------------------ negative controls (each proves it exercises its condition)
def neg_run(sess_kw, mode="p1", skip_start=False, skip_end=False):
    s = AX.Session(BUILD, **sess_kw)
    s.start(skip_start=skip_start)
    rc = s.run(GEN + [mode], env=GEN_ENV).returncode
    r = s.stop(MATCH, skip_end=skip_end)
    r["_stderr_all"] = list(s._err); r["_action_rc"] = rc
    return r

def errtext(r): return "\n".join(r.get("_stderr_all", []))

def neg_record(cid, condition, r, validity, extra=None, rec=True):
    failed = not r["complete"]
    valid = all(validity.values())
    verdict = "PASS" if (failed and valid) else ("NOT VALID" if failed else "FAIL")
    detail = {"session_failed": failed, "validity": validity, "fail_reasons": r["fail_reasons"], "counters": r["counters"],
              "records": r["records"], "stats": r["stats"], "loader_rc": r["loader_rc"], "loader_stderr_tail": r["loader_stderr"][-6:], **(extra or {})}
    if rec:
        record(cid, "negative", condition + " -> session FAIL, and the run proves that THIS condition caused it", verdict, detail)
        save_session(cid, r)
    AX.forget(r)
    return verdict == "PASS", detail

def zero_counters(c): return c is not None and all(v == 0 for k, v in c.items() if k != "loader_records")   # loader_records counts the program-stat records

def n1(rec=True, obj="argvexec.bpf.o", mut=()):
    r = neg_run({"obj": obj, "mut": mut, "fault": "mute"})
    ps = {p["program"]: p for p in (r.get("prog_stats") or [])}
    v = {"detector_ready": r["notes"] == [] and r["loader_rc"] == 0, "no_detector_error_output": not r["loader_stderr"],
         "all_counters_zero_and_no_event_records": zero_counters(r["counters"]) and sum(n for k, n in r["records"].items() if k != "records_progstat") == 0,
         "exec_program_was_invoked_while_muted": ps.get("on_exec", {}).get("run_cnt", 0) > 0,
         "reasons_exactly_no_events_and_sentinels": sorted(r["fail_reasons"]) == sorted([AX.R_START, AX.R_END, AX.R_NOEV])}
    return neg_record("N1-NO-EVENTS", "detector attached but observes no event at all (fault=mute)", r, v, rec=rec)

def n2(rec=True, obj="argvexec.bpf.o", mut=()):
    r = neg_run({"obj": obj, "mut": mut, "rb_bytes": 8192, "stall_ms": 3000}, mode="p9")
    c = r["counters"] or {}
    v = {"detector_ready": r["loader_rc"] == 0, "ring_buffer_reserve_failures_counted": c.get("rb_drop", 0) > 0,
         "loss_reason_reported": AX.R_LOSS in r["fail_reasons"], "no_read_errors": c.get("read_err_argv", 1) == 0}
    return neg_record("N2-EVENT-LOSS", "ring buffer too small (8 KiB) + consumer stalled 3 s + 100 x 32 KiB argv burst", r, v,
                      {"companion": "P9-BURST-100x32K runs the same burst with the default 64 MiB buffer and must pass"}, rec=rec)

def n3a(rec=True):
    d = tempfile.mkdtemp(prefix="mjc5299-n3-", dir="/run" if os.access("/run", os.W_OK) else None); os.chmod(d, 0o755)
    shutil.copy(f"{BUILD}/argvexec", f"{d}/argvexec"); shutil.copy(f"{BUILD}/argvexec.bpf.o", f"{d}/argvexec.bpf.o")
    os.chmod(f"{d}/argvexec", 0o755); os.chmod(f"{d}/argvexec.bpf.o", 0o644)
    pre = subprocess.run(["setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups", "/usr/bin/test", "-r", f"{d}/argvexec.bpf.o", "-a", "-x", f"{d}/argvexec"]).returncode
    r = neg_run({"obj": f"{d}/argvexec.bpf.o", "loader": f"{d}/argvexec", "run_as": "nobody"})
    t = errtext(r)
    v = {"precondition_nobody_can_read_object_and_run_loader": pre == 0,
         "first_bpf_syscall_refused_with_EPERM": r["loader_rc"] in (4, 6) and bool(re.search(r"ERROR: (load|enable stats): Operation not permitted", t)),
         "not_ready": AX.R_NOT_READY in r["fail_reasons"]}
    shutil.rmtree(d, ignore_errors=True)
    return neg_record("N3a-NO-BPF-PRIVILEGE", "eBPF unavailable: loader runs as nobody without capabilities (bpf() -> EPERM)", r, v, rec=rec)

def n3b(rec=True):
    r = neg_run({"loader": "/bin/false"})
    v = {"no_ready_line": not r["ready_line"], "exit_status_1": r["loader_rc"] == 1, "no_records": r["counters"] is None and sum(r["records"].values()) == 0,
         "not_ready": AX.R_NOT_READY in r["fail_reasons"]}
    return neg_record("N3b-NO-DETECTOR", "detector absent: loader replaced by /bin/false", r, v, rec=rec)

def n4(rec=True):
    r = neg_run({"obj": "argvexec-n4-broken.bpf.o"})
    t = errtext(r)
    v = {"exit_status_4_load": r["loader_rc"] == 4 and "ERROR: load" in t, "verifier_log_present": "BEGIN PROG LOAD LOG" in t,
         "verifier_rejected_the_chunk_read": bool(re.search(r"invalid access to memory|invalid mem access|outside of the allowed memory range|max value is outside", t)),
         "not_ready": AX.R_NOT_READY in r["fail_reasons"]}
    return neg_record("N4-PROGRAM-ERROR", "broken BPF program (chunk read 64 bytes beyond the record) rejected by the verifier", r, v,
                      {"verifier_lines": [l for l in r.get("_stderr_all", []) if re.search(r"invalid|outside|R\d+ ", l)][:6]}, rec=rec)

def _target(r):
    return [e for e in r["events"] if e["in_scope"] and e["nchunks"] == 4]

def n5a(rec=True, obj="argvexec.bpf.o", mut=()):
    r = neg_run({"obj": obj, "mut": mut, "fault": "drop", "fault_idx": 1}, mode="p3")
    c = r["counters"] or {}; tg = _target(r)
    v = {"fault_injected_once": c.get("faults") == 1, "no_loss_no_read_error": c.get("rb_drop", 1) == 0 and c.get("read_err_argv", 1) == 0,
         "target_block_rejected_for_missing_chunk": len(tg) == 1 and not tg[0]["complete"] and "missing/unexpected chunk index" in tg[0]["why"],
         "reasons_exactly_incomplete_block": r["fail_reasons"] == [AX.R_INCOMPLETE]}
    return neg_record("N5a-DROPPED-CHUNK", "argv block incomplete: chunk 1 of 4 never emitted (fault=drop)", r, v, rec=rec)

def n5b(rec=True, obj="argvexec.bpf.o", mut=()):
    r = neg_run({"obj": obj, "mut": mut, "fault": "dupidx", "fault_idx": 2}, mode="p3")
    c = r["counters"] or {}; tg = _target(r)
    v = {"fault_injected_once": c.get("faults") == 1, "no_loss_no_read_error": c.get("rb_drop", 1) == 0 and c.get("read_err_argv", 1) == 0,
         "target_block_rejected_for_duplicate_index": len(tg) == 1 and not tg[0]["complete"] and "duplicate chunk index" in tg[0]["why"],
         "reasons_exactly_incomplete_block": r["fail_reasons"] == [AX.R_INCOMPLETE]}
    return neg_record("N5b-CORRUPTED-CHUNK", "argv block corrupted: chunk 2 carries index 1 (fault=dupidx)", r, v, rec=rec)

def n6(rec=True, obj="argvexec.bpf.o", mut=()):
    r = neg_run({"obj": obj, "mut": mut, "fault": "read", "fault_idx": 1}, mode="p3")
    c = r["counters"] or {}; tg = _target(r)
    v = {"fault_injected_once": c.get("faults") == 1, "read_error_counted_once": c.get("read_err_argv") == 1, "no_loss": c.get("rb_drop", 1) == 0,
         "target_block_rejected_for_read_error": len(tg) == 1 and not tg[0]["complete"] and any(w.startswith("read error") for w in tg[0]["why"]),
         "reasons_exactly_read_error_and_incomplete": sorted(r["fail_reasons"]) == sorted([AX.R_READ, AX.R_INCOMPLETE])}
    return neg_record("N6-READ-ERROR", "bpf_probe_read_user() of chunk 1 fails for real (unmapped address, -EFAULT) (fault=read)", r, v, rec=rec)

def n7a(rec=True):
    r = neg_run({}, skip_start=True)
    v = {"detector_ready": r["loader_rc"] == 0, "reasons_exactly_start_missing": r["fail_reasons"] == [AX.R_START], "events_observed": r["stats"]["events_observed"] > 0}
    return neg_record("N7a-NO-START-SENTINEL", "START sentinel not executed", r, v, rec=rec)

def n7b(rec=True):
    r = neg_run({}, skip_end=True)
    v = {"detector_ready": r["loader_rc"] == 0, "reasons_exactly_end_missing": r["fail_reasons"] == [AX.R_END], "events_observed": r["stats"]["events_observed"] > 0}
    return neg_record("N7b-NO-END-SENTINEL", "END sentinel not executed", r, v, rec=rec)

def n8(rec=True):
    r = neg_run({"fault": "nopend"})
    c = r["counters"] or {}
    v = {"fault_injected": c.get("faults", 0) > 0, "unmatched_counted": c.get("unmatched", 0) > 0,
         "reasons_exactly_unmatched": r["fail_reasons"] == [AX.R_UNMATCHED]}
    return neg_record("N8-UNLINKED-EXEC", "syscall entry not stored for the scope (fault=nopend) -> exec events cannot be linked", r, v, rec=rec)

def old_pattern():
    env = {"PATH": os.environ["PATH"], **OLD}
    r, st, rc, sp, probs, _ = traced([f"{HERE}/old-transport-control.sh"], OLDMATCH, env)
    cv = crossval.compare(r, st, OLDMATCH, launcher_tids=(sp,) if sp else ())
    want = sorted([("execve", canon({"A": [[8, 15]], "K": [[9, 16]]})), ("execve", canon({"A": [[3, 15]], "K": [[4, 16]]}))])
    eh, sh = scope_hits(r), strace_hits(st, OLDMATCH)
    ok = r["complete"] and eh == want and sh == want and cv["equal"] and probs == 0
    record("N-OLD-PATTERN", "detection", "former `setpriv ... env -i NAME=value` pattern: markers in setpriv argv[8],[9] and env argv[3],[4] seen by BOTH", "PASS" if ok else "FAIL",
           {"ebpf_as_expected": eh == want, "strace_as_expected": sh == want, "crossval_equal": cv["equal"], "crossval_pairs": cv["pairs"],
            "crossval_disagreements": len(cv["disagreements"]), "only_ebpf": len(cv["only_ebpf"]), "only_strace": len(cv["only_strace"]),
            "failed_attempt_pairs": cv["failed_attempt_pairs"], "script_rc": rc, "session": session_summary(r)})
    dump("crossval/N-OLD-PATTERN.json", cv); save_session("N-OLD-PATTERN", r); AX.forget(r)

NEG = {"N1-NO-EVENTS": n1, "N2-EVENT-LOSS": n2, "N3a-NO-BPF-PRIVILEGE": n3a, "N3b-NO-DETECTOR": n3b, "N4-PROGRAM-ERROR": n4,
       "N5a-DROPPED-CHUNK": n5a, "N5b-CORRUPTED-CHUNK": n5b, "N6-READ-ERROR": n6, "N7a-NO-START-SENTINEL": n7a,
       "N7b-NO-END-SENTINEL": n7b, "N8-UNLINKED-EXEC": n8}

# ------------------------------------------------------------------ detector mutations (only after a passing pristine baseline)
DMS = [
    ("DM1-ONE-CHUNK", "BPF emits only the first argv chunk (old length limit)", {"obj": "argvexec-dm1-one-chunk.bpf.o"}, ["P3-LONG-ARGV-LAST", "P5-MULTI", "P8-CHUNK-BORDERS"]),
    ("DM2-NO-EXECVEAT", "execveat syscall-entry probe disabled", {"obj": "argvexec-dm2-no-execveat.bpf.o"}, ["P4-EXECVEAT"]),
    ("DM3-SEARCH-16", "marker search limited to the first 16 arguments", {"mut": {"DM3"}}, ["P2-AFTER-16", "P3-LONG-ARGV-LAST", "P5-MULTI"]),
    ("DM4-DROP-LAST-CHUNK", "last chunk not appended during reassembly", {"mut": {"DM4"}}, ["P3-LONG-ARGV-LAST", "P8-CHUNK-BORDERS"]),
    ("DM5-NO-COMPLETENESS", "missing / duplicated chunks accepted (completeness check removed)", {"mut": {"DM5"}}, ["N5a-DROPPED-CHUNK", "N5b-CORRUPTED-CHUNK"]),
    ("DM6-IGNORE-READ-ERRORS", "bpf_probe_read_user() errors ignored", {"mut": {"DM6"}}, ["N6-READ-ERROR"]),
    ("DM7-NO-LINK", "sched_process_exec not linked to the syscall-entry map", {"obj": "argvexec-dm7-no-link.bpf.o"}, ["P1-FIRST-ARG", "P4-EXECVEAT"]),
]

def run_control(cid, obj="argvexec.bpf.o", mut=()):
    if cid in EXPECT: return positive(cid, obj=obj, mut=mut, rec=False)
    return NEG[cid](rec=False, obj=obj, mut=mut)

def mutations():
    out = {}
    for did, what, kw, controls in DMS:
        base = {c: run_control(c) for c in controls}
        base_ok = all(v[0] for v in base.values())
        if not base_ok:
            out[did] = {"what": what, "controls": controls, "baseline_pass": False, "verdict": "NOT RUN (baseline failed)",
                        "baseline_failures": {c: v[1].get("fail_reasons") or v[1].get("session", {}).get("fail_reasons") for c, v in base.items() if not v[0]}}
            say(f"NOT RUN    {did:24s} baseline failed"); continue
        res = {c: run_control(c, obj=kw.get("obj", "argvexec.bpf.o"), mut=kw.get("mut", ())) for c in controls}
        killed = [c for c, v in res.items() if not v[0]]
        out[did] = {"what": what, "controls": controls, "baseline_pass": True, "killed_by": killed,
                    "mutant_results": {c: {"control_passed": v[0], "fail_reasons": v[1].get("fail_reasons") or v[1].get("session", {}).get("fail_reasons"),
                                           "ebpf_detected_as_expected": v[1].get("ebpf_detected_as_expected"), "crossval_equal": v[1].get("crossval_equal"),
                                           "validity": v[1].get("validity")} for c, v in res.items()},
                    "verdict": "PASS (mutation detected)" if killed else "FAIL (mutation NOT detected)"}
        say(f"{out[did]['verdict'].split()[0]:10s} {did:24s} {what} -> detected by {killed}")
    dump("detector-mutations.json", out)
    for did, v in out.items():
        RESULTS[did] = {"kind": "mutation", "expected": v["what"] + " -> detected after a passing baseline", "verdict": v["verdict"].split(" (")[0], "detail": v}

# ------------------------------------------------------------------ fake-secret transport chain
def chain(kind="clean"):
    """kind=clean: probe.mjs is the harness stand-in (must see the secrets in its ENVIRONMENT; no argv anywhere may hold one).
    kind=leak : detection control inside the same sandbox context (PID namespace, setpriv uid, loopback netns): the stand-in is
                /bin/sh -c 'exec /bin/true "$MJC_A_PASSWORD" "$MJC_PREVIEW_KEY"' - BOTH detectors must report exactly that leak."""
    cseed = uuid.uuid4().hex[:8]; os.environ["MJC_CHAIN_SEED"] = cseed
    src = open(f"{HERE}/chain_setup_5299.py").read(); g = {"__file__": f"{HERE}/chain_setup_5299.py", "__name__": "chain_setup"}
    exec(compile(src, "chain-setup", "exec"), g)
    D = g["D"]; RED.extend(sorted(D.values(), key=len, reverse=True)); RED.sort(key=len, reverse=True)
    cm = markers.Matcher(dict(D), ["_MARKER_" + str(5000 + 299) + "_" + cseed])
    shutil.rmtree(g["WORK"], ignore_errors=True)
    if kind == "clean": cmd = [f"{g['TOOLS']}/sandbox-run.sh", "exec", g["NODE"], f"{g['REH']}/probe.mjs", "500"]
    else: cmd = [f"{g['TOOLS']}/sandbox-run.sh", "exec", "/bin/sh", "-c", 'exec /bin/true "$MJC_A_PASSWORD" "$MJC_PREVIEW_KEY"']
    try:
        r, st, rc, sp, probs, out = traced(cmd, cm, g["with_allow"](), carrier=g["rec"](D), capture=True)
    finally:
        g["stub"].terminate(); shutil.rmtree(g["pki"], ignore_errors=True); shutil.rmtree(g["WORK"], ignore_errors=True)
    cv = crossval.compare(r, st, cm, launcher_tids=(sp,) if sp else ())
    e_frag = sum((e["fragments"] or 0) for e in r["events"])
    stdout_clean = not any(v.encode() in out for v in D.values())
    common = {"chain_rc": rc, "ebpf_fragments": e_frag, "stdout_contains_marker": not stdout_clean, "crossval_equal": cv["equal"], "crossval_pairs": cv["pairs"],
              "crossval_agree": cv["agree"], "crossval_disagreements": len(cv["disagreements"]), "only_ebpf": len(cv["only_ebpf"]), "only_strace": len(cv["only_strace"]),
              "failed_attempt_pairs": cv["failed_attempt_pairs"], "failed_attempts_agree": cv["failed_attempts_agree"], "strace_parse_problems": probs,
              "scope_comms": sorted({e["comm"] for e in r["events"] if e["in_scope"]}), "session": session_summary(r)}
    if kind == "clean":
        try: probe = json.loads(out.decode().strip().splitlines()[-1])
        except Exception: probe = {}
        transported = bool(probe) and all(probe.get("env_sha256", {}).get(n) == hashlib.sha256(D[n].encode()).hexdigest() for n in D)
        e_hits = [e["comm"] for e in r["events"] if e["marker_positions"]]
        s_hits = [s["syscall"] for s in st if cm.scan(s["argv"] or [])[0]]
        ok = (rc == 0 and r["complete"] and transported and not e_hits and e_frag == 0 and not s_hits and cv["equal"] and probs == 0
              and r["stats"]["scope_events"] >= 10 and probe.get("own_cmdline_contains_secret") is False and stdout_clean)
        cid = "C-FAKE-SECRET-CHAIN"
        record(cid, "transport", "pipe -> sandbox-run.sh -> inner.sh -> launch.py -> harness stand-in: secrets reach the harness ENVIRONMENT, "
               "no marker in ANY argv (eBPF: all complete blocks machine-wide; strace), detector complete, cross-validation equal", "PASS" if ok else "FAIL",
               {"fake_secrets_reached_harness_env": transported, "harness_own_cmdline_contains_secret": probe.get("own_cmdline_contains_secret"),
                "ebpf_marker_events": len(e_hits), "strace_marker_events": len(s_hits), **common})
    else:
        want = [("execve", canon({"MJC_A_PASSWORD": [[1, 0]], "MJC_PREVIEW_KEY": [[2, 0]]}))]
        eh = sorted((e["syscall"], canon(e["marker_positions"])) for e in r["events"] if e["marker_positions"])
        sh = strace_hits(st, cm)
        ok = rc == 0 and r["complete"] and eh == want and sh == want and cv["equal"] and probs == 0 and e_frag == 0
        cid = "C-CHAIN-LEAK-CONTROL"
        record(cid, "detection", "same chain, stand-in deliberately puts 2 fake secrets into /bin/true argv[1],[2] inside the sandbox -> BOTH detectors report exactly that",
               "PASS" if ok else "FAIL", {"ebpf_as_expected": eh == want, "strace_as_expected": sh == want, "ebpf_marker_events": len(eh), "strace_marker_events": len(sh), **common})
    dump(f"crossval/{cid}.json", cv); save_session(cid, r); AX.forget(r)

# ------------------------------------------------------------------ environment
def env_report():
    def sh(c):
        try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception as e: return f"error {type(e).__name__}"
    e = {"kernel": platform.release(), "os": sh("grep PRETTY_NAME /etc/os-release"), "image": f"{os.environ.get('ImageOS', '?')} {os.environ.get('ImageVersion', '?')}",
         "libbpf": sh("dpkg-query -W -f '${Version}' libbpf-dev 2>/dev/null"), "clang": sh("clang --version | head -1"), "strace": sh("strace -V | head -1"),
         "btf_vmlinux": os.path.exists("/sys/kernel/btf/vmlinux"), "uid": os.getuid(), "caps": sh("grep -E 'Cap(Eff|Bnd)' /proc/self/status"),
         "unprivileged_bpf_disabled": sh("cat /proc/sys/kernel/unprivileged_bpf_disabled"), "perf_event_paranoid": sh("cat /proc/sys/kernel/perf_event_paranoid"),
         "cgroup2_root": AX.cgroup2_root(), "nproc": os.cpu_count(), "plan": PLAN, "marker_width": W}
    loads = {}
    for mech in AX.ENTRIES:                                   # does each mechanism load and attach? (linkage is measured by calibrate())
        s = AX.Session(BUILD, entry=mech); s.start(); r = s.stop(MATCH)
        loads[mech] = {"ready_line": s.ready_line, "loaded_and_attached": bool(s.ready), "session_fail_reasons": r["fail_reasons"], "prog_stats": r.get("prog_stats"),
                       "loader_stderr_tail": r["loader_stderr"][-4:]}
        AX.forget(r)
    e["entry_mechanisms_load"] = loads
    dump("environment.json", e); say("ENV", json.dumps(e))
    return any(v["loaded_and_attached"] for v in loads.values())

# ------------------------------------------------------------------ main
t0 = time.time()
attached = env_report()
if not attached:
    say("STOP: the detector did not run cleanly in the environment probe; nothing else is meaningful")
if PLAN == "run1" and attached:
    say("== run 1: basic positive controls, read-error control, preliminary cross-validation ==")
    for cid in ("P1-FIRST-ARG", "P2-AFTER-16", "P3-LONG-ARGV-LAST", "P4-EXECVEAT", "P8-CHUNK-BORDERS"): positive(cid)
    n6()
elif PLAN in ("run2", "local") and attached:
    say("== syscall entry/exit mechanism calibration =="); calibrate()
    say("== positive controls ==")
    for cid in EXPECT: positive(cid)
    say("== negative controls ==");
    for f in NEG.values(): f()
    old_pattern()
    say("== detector mutations =="); mutations()
    if PLAN == "run2":
        say("== fake-secret transport chain =="); chain("leak"); chain("clean")
elif PLAN == "chainonly" and attached:
    say("== fake-secret transport chain =="); chain("leak"); chain("clean")
dump("controls.json", RESULTS)
with open(f"{OUT}/control-matrix.md", "w") as m:
    m.write("| ID | Kind | Expected | Result |\n|---|---|---|---|\n")
    for k, v in RESULTS.items(): m.write(redact(f"| {k} | {v['kind']} | {v['expected']} | {v['verdict']} |\n"))
bad = [k for k, v in RESULTS.items() if v["kind"] != "diagnostic" and v["verdict"] not in ("PASS",)]
nd = sum(v["kind"] != "diagnostic" for v in RESULTS.values())
say(f"\n{nd - len(bad)}/{nd} PASS (diagnostics excluded); not passing: {bad}; elapsed {time.time() - t0:.0f}s")
open(f"{OUT}/run.log", "w").write("\n".join(LOG) + "\n")
sys.exit(0 if attached and not bad and RESULTS else 1)
