#!/usr/bin/env python3
"""MJC Phase 5.29.9 - offline unit tests (no root, no BPF): marker scheme/matcher, strace parser, argv model (binfmt_script),
bprm->filename rule, and the record-stream parser of argvexec.py on synthetic streams (completeness, read errors, loss,
linkage, sentinels, counters). Values used here are synthetic test strings, not markers of any run."""
import os, struct, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import markers, strace_exec, crossval
import argvexec as AX

R = []
def t(name, ok): R.append(ok); print(("PASS  " if ok else "FAIL  ") + name)

# ---- markers
seed = "0123abcd"
ms = {k: markers.mk(seed, k) for k in range(0, 10000, 1)}
t("marker width is fixed for k = 0..9999", len({len(v) for v in ms.values()}) == 1)
t("no marker is a substring of another (k = 0..120, incl. 1 vs 10..19 / 11 / 100)", all(not (a in b) for i, a in list(ms.items())[:121] for j, b in list(ms.items())[:121] if i != j))
try: markers.Matcher({"a": "XYZ", "b": "XYZW"}); amb = False
except ValueError: amb = True
t("ambiguous marker sets are refused", amb)
m = markers.Matcher({k: ms[k] for k in range(20)}, [markers.family_prefix(seed)])
pos, fr = m.scan([b"true", ms[1].encode(), b"x" + ms[11].encode() + b"y" + ms[1].encode()])
t("exact positions with offsets; marker 1 is NOT reported inside marker 11", pos == {"1": [[1, 0], [2, 1 + len(ms[11]) + 1]], "11": [[2, 1]]} and fr == 0)
cut = ms[5].encode()[:-3]
pos, fr = m.scan([b"a" + cut, b"b"])
t("a split / truncated marker is reported as a FRAGMENT, not as a hit", pos == {} and fr == 1)
_y = "_MARKER_" + str(5000 + 299) + "_s"; _a = "FAKE" + "_A_X" + _y + "_Z"; _b = "FAKE" + "_B_X" + _y + "_Z"
cm = markers.Matcher({"A": _a, "B": _b}, [_y])
pos, fr = cm.scan([b"env", b"V=" + _a.encode(), _y.encode()])
t("prefix inside a complete marker is not a fragment; a lone prefix is", pos == {"A": [[1, 2]]} and fr == 1)
# chunk border reassembly: a marker split across two 4096-byte chunks is found after joining
blk = bytearray(b"z" * 9000); mk0 = ms[0].encode(); blk[4096 - 10:4096 - 10 + len(mk0)] = mk0
joined = bytes(blk[:4096]) + bytes(blk[4096:])
t("marker straddling a chunk border is found after reassembly", m.scan([joined])[0] == {"0": [[0, 4086]]})

# ---- strace parser
def hx(b): return "".join("\\x%02x" % c for c in b)
lines = [
    f'100   execve("{hx(b"/bin/true")}", ["{hx(b"true")}", "{hx(ms[3].encode())}"], 0x7ffd /* 3 vars */) = 0',
    f'101   execveat(3<{hx(b"/usr/bin/true")}>, "", ["{hx(b"true")}", "{hx(b"x")}"], 0x7f00 /* 0 vars */, AT_EMPTY_PATH) = 0',
    f'102   execve("{hx(b"/nope")}", ["{hx(b"nope")}"], 0x1 /* 1 vars */) = -1 ENOENT (No such file or directory)',
    f'103   execve("{hx(b"/bin/sh")}", ["{hx(b"sh")}"], 0x1 /* 1 vars */ <unfinished ...>',
    f'103   <... execve resumed>) = 0',
    f'104   execve("{hx(b"/bin/x")}", NULL, NULL) = -1 EFAULT (Bad address)',
]
ev, probs = strace_exec.parse("\n".join(lines).encode())
t("strace: 5 attempts parsed, no parse problems", len(ev) == 5 and probs == 0)
t("strace: execve argv and marker position", ev[0]["argv"] == [b"true", ms[3].encode()] and ev[0]["ret"] == 0)
t("strace: execveat dirfd, decoded fd path (-y), AT_EMPTY_PATH", ev[1]["syscall"] == "execveat" and ev[1]["dirfd"] == 3 and ev[1]["dirfd_path"] == b"/usr/bin/true" and ev[1]["flags"] == 0x1000)
t("strace: failed attempt -> ret_errno -ENOENT", ev[2]["ret_errno"] == -2)
t("strace: unfinished/resumed joined", ev[3]["tid"] == 103 and ev[3]["ret"] == 0)
t("strace: NULL argv", ev[4]["argv"] is None and ev[4]["ret_errno"] == -14)

# ---- argv model
d = tempfile.mkdtemp()
def script(name, first):
    p = os.path.join(d, name); open(p, "wb").write(first + b"\necho\n"); return p.encode()
s1 = script("a.sh", b"#!/usr/bin/env bash"); s2 = script("b.sh", b"#!/bin/sh"); s3 = script("c.sh", b"#!  /bin/sh   -e -x   ")
s4 = script("nested.sh", b"#!" + s2)
st = lambda p, argv: {"path": p, "dirfd": -100, "dirfd_path": None, "flags": 0, "argv": argv, "syscall": "execve"}
a, ip, lv, err = crossval.model_l2(st(s1, [b"a.sh", b"x", b"y"]))
t("model: '#!/usr/bin/env bash' -> [env, bash, path, x, y] (+2)", a == [b"/usr/bin/env", b"bash", s1, b"x", b"y"] and ip == b"/usr/bin/env")
a, ip, lv, err = crossval.model_l2(st(s2, [b"b.sh"]))
t("model: '#!/bin/sh' -> [sh, path] (+1, argv[0] replaced)", a == [b"/bin/sh", s2])
a, ip, lv, err = crossval.model_l2(st(s3, [b"c", b"q"]))
t("model: leading/trailing blanks; the rest of the line is ONE argument", a == [b"/bin/sh", b"-e -x", s3, b"q"])
a, ip, lv, err = crossval.model_l2(st(s4, [b"n", b"q"]))
t("model: nested script (script interpreter is a script)", a == [b"/bin/sh", s2, s4, b"q"] and len(lv) == 2 and ip == b"/bin/sh")
a, ip, lv, err = crossval.model_l2(st(b"/bin/true", []))
t("model: argc 0 -> kernel inserts an empty argv[0]", a == [b""])
a, ip, lv, err = crossval.model_l2(st(b"rel/x", [b"x"]))
t("model: relative path without a known directory is NOT guessed", a is None and bool(err))
t("bprm->filename: execveat AT_EMPTY_PATH -> /dev/fd/N", crossval.bprm_filename("execveat", b"", 3, 0x1000) == b"/dev/fd/3")
t("bprm->filename: execveat relative -> /dev/fd/N/path; absolute / AT_FDCWD -> path",
  crossval.bprm_filename("execveat", b"x", 5, 0) == b"/dev/fd/5/x" and crossval.bprm_filename("execveat", b"/a", 5, 0) == b"/a" and crossval.bprm_filename("execveat", b"x", -100, 0) == b"x")

# ---- record-stream parser (synthetic)
def sess(mut=()):
    s = object.__new__(AX.Session)
    s.scope = type("S", (), {"id": 77})(); s.nonce = "n0nce"; s.ready = True; s._err = ["READY x", "STOPPED records=0 code=0"]; s.t_ready_ns = 10
    s.mut = set(mut); s.ready_line = "READY"; s.notes = []; s.entry = "fentry"; s.fault = "none"; s.fault_idx = 0; s.rb_bytes = 1; s.stall_ms = 0; s.obj = "x"
    return s
def rec(b): return struct.pack("<I", len(b)) + b
def pad(b, n): return b.ljust(n, b"\0")
def exec_rec(seq, tid, argv, cg=77, matched=1, sc=0, ts=100):
    blk = b"".join(a + b"\0" for a in argv); n = (len(blk) + 4095) // 4096
    return AX.F_EXEC.pack(1, sc, seq, seq + 1000, ts, cg, tid, tid, tid, matched, -100, 0, len(argv), 0, 0, 10, len(argv), 10, 10, n, 0, 0, 0x1000, len(blk),
                          pad(b"true", 16), pad(b"/bin/true", 256), pad(b"/bin/true", 256), pad(b"/bin/true", 256)), blk, n
def chunks(seq, tid, blk, n, rc=None, drop=None, dupidx=None):
    out, errs, emitted = [], 0, 0
    for i in range(n):
        if drop == i: continue
        part = blk[i * 4096:(i + 1) * 4096]; r = (rc or {}).get(i, 0); errs += r != 0; emitted += 1
        idx = dupidx[1] if dupidx and dupidx[0] == i else i
        out.append(rec(AX.F_CHUNK.pack(2, idx, seq, tid, r, len(part), 0) + pad(part if not r else b"", 4096)))
    out.append(rec(AX.F_END.pack(3, emitted, seq, tid, errs, 0, 0)))
    return out, emitted, errs
def stream(execs, extra=(), ctr_over=None, counters=True):
    body, ce, cc, cn = [], 0, 0, 0
    for (seq, tid, argv, kw, ckw) in execs:
        e, blk, n = exec_rec(seq, tid, argv, **kw); body.append(rec(e)); ce += 1
        ch, em, er = chunks(seq, tid, blk, n, **ckw); body += ch; cc += em; cn += 1
    body += list(extra)
    c = dict(zip(AX.CTR, [0] * AX.NCTR)); c.update({"enter": ce, "exec": ce, "chunks": cc, "ends": cn})
    c.update(ctr_over or {})
    nrec = len(body)
    if counters: body.append(rec(AX.F_CTR.pack(6, AX.NCTR, nrec, *[c[k] for k in AX.CTR])))
    return b"".join(body)
S0 = (1, 1, [b"/bin/true", b"MJCSENTINEL_START_n0nce"], {}, {}); S9 = (99, 9, [b"/bin/true", b"MJCSENTINEL_END_n0nce"], {}, {})
big = [b"true"] + [b"a%03d" % i + b"x" * 40 for i in range(298)] + [ms[0].encode()]
def run(execs, mut=(), **kw):
    s = sess(mut); return s.parse(stream(execs, **kw), 0, m, set())
r = run([S0, (5, 5, big, {}, {}), S9])
t("clean stream: complete, marker found in the last argument of a 4-chunk block", r["complete"] and r["events"][1]["marker_positions"] == {"0": [[299, 0]]} and r["events"][1]["nchunks"] == 4)
r = run([S0, (5, 5, big, {}, {"drop": 1}), S9], ctr_over={"chunks": 6})
t("missing chunk -> block incomplete -> FAIL, and the marker is NOT evaluated on partial data", not r["complete"] and AX.R_INCOMPLETE in r["fail_reasons"] and r["events"][1]["marker_positions"] is None)
r = run([S0, (5, 5, big, {}, {"dupidx": (2, 1)}), S9])
t("duplicate chunk index -> incomplete -> FAIL", not r["complete"] and "duplicate chunk index" in r["events"][1]["why"])
r = run([S0, (5, 5, big, {}, {"rc": {1: -14}}), S9], ctr_over={"read_err_argv": 1})
t("read error rc=-14 -> argv read errors + incomplete -> FAIL", sorted(r["fail_reasons"]) == sorted([AX.R_READ, AX.R_INCOMPLETE]) and r["events"][1]["read_rcs"] == [-14])
r = run([S0, (5, 5, big, {}, {}), S9], ctr_over={"rb_drop": 3})
t("ring-buffer reserve failures -> events lost -> FAIL", AX.R_LOSS in r["fail_reasons"])
r = run([S0, (5, 5, [b"true", b"x"], {"matched": 0, "sc": 9}, {}), S9], ctr_over={"unmatched": 1})
t("unmatched exec in scope -> FAIL (no silent 'unknown')", r["fail_reasons"] == [AX.R_UNMATCHED] and r["events"][1]["syscall"] == "none")
r = run([S0, (5, 5, [b"true", b"x"], {"matched": 0, "sc": 9, "cg": 5, "ts": 50}, {}), S9], ctr_over={"unmatched": 1})
t("unmatched exec OUTSIDE scope after attach -> unexplained -> FAIL", AX.R_OUT in r["fail_reasons"])
r = run([S0, (5, 5, [b"true", b"x"], {"matched": 0, "sc": 9, "cg": 5, "ts": 5}, {}), S9], ctr_over={"unmatched": 1})
t("unmatched exec OUTSIDE scope that began before attach -> explained, listed", r["complete"] and len(r["out_of_scope_explained"]) == 1)
r = run([(5, 5, [b"true"], {}, {}), S9])
t("missing START sentinel -> FAIL", r["fail_reasons"] == [AX.R_START])
r = run([S0, (5, 5, [b"true"], {}, {}), S9], counters=False)
t("no final counters record (loader not stopped cleanly) -> FAIL", AX.R_NO_CTR in r["fail_reasons"])
r = run([S0, (5, 5, [b"true"], {}, {}), S9], ctr_over={"exec": 7})
t("counters disagree with the records -> FAIL", AX.R_CONSIST in r["fail_reasons"])
r = sess().parse(b"", 0, m, set())
t("empty stream -> FAIL (absence of events is never a pass)", not r["complete"] and AX.R_NOEV in r["fail_reasons"])
r = run([S0, (5, 5, big, {}, {"drop": 1}), S9], mut={"DM5"}, ctr_over={"chunks": 6})
t("mutation DM5 really removes the completeness check (control for the mutation test)", r["complete"])
r = run([S0, (5, 5, big, {}, {}), S9], mut={"DM3"})
t("mutation DM3 really limits the search to 16 arguments", r["events"][1]["marker_positions"] == {})
def prog_rec(name, misses): return rec(AX.F_PROG.pack(7, 0, pad(name.encode(), 48), 10, 10, misses))
r = run([S0, (5, 5, [b"true"], {}, {}), S9], extra=[prog_rec("on_exec", 1)])
t("BPF program recursion_misses > 0 -> invocations missed -> FAIL", AX.R_MISSES in r["fail_reasons"] and r["prog_stats"][0]["recursion_misses"] == 1)
s = sess(); s.ready_line = "READY entry=fentry progs=6"
r = s.parse(stream([S0, (5, 5, [b"true"], {}, {}), S9], extra=[prog_rec("on_exec", 0)]), 0, m, set())
t("fewer program-statistics records than attached programs -> FAIL", AX.R_PSTATS in r["fail_reasons"])
print(f"\n{sum(R)}/{len(R)} offline tests passed")
sys.exit(0 if all(R) else 1)
