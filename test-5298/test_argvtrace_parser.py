#!/usr/bin/env python3
"""Offline unit tests of the argvtrace parser against SYNTHETIC bpftrace output (same record format, %r escaping). Runs without eBPF."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import argvtrace
res = []
def chk(n, ok): res.append(ok); print(("PASS  " if ok else "FAIL  ") + n)
def esc(b): return b"".join(bytes([c]) if 0x21 <= c < 0x7f and c != 0x5c else b"\\x%02x" % c for c in b)
def emit(pid, tid, cg, argv, syscall=0, chunk=256, drop_chunk=None, before=b"P" * 600, after=b"E" * 300):
    block = b"".join(a + b"\0" for a in argv); L = len(block); mem = before + block + after; s = len(before)
    out = [b"S %d %d %d %d /bin/true" % (pid, tid, cg, syscall), b"B %d %d %d %d true" % (pid, tid, cg, L)]
    off, n = 0, 0
    while off + chunk < L:
        if n != drop_chunk: out.append(b"C %d %d " % (tid, off) + esc(mem[s + off: s + off + chunk]))
        off += chunk; n += 1
    out.append(b"T %d %d " % (tid, off) + esc(mem[s + L - chunk: s + L]))
    out.append(b"Z %d %d %d" % (tid, L, n))
    return b"\n".join(out) + b"\n"
S = argvtrace.Session(bpftrace="/bin/false"); S.ready = True; S.scope.id = 777
N = S.nonce.encode()
sent = emit(1, 1, 777, [b"/bin/true", b"MJCSENTINEL_START_" + N]) + emit(2, 2, 777, [b"/bin/true", b"MJCSENTINEL_END_" + N])
M = ["MK_ALPHA_1", "MK_BETA_2"]
def P(raw, err=b"", rc=0): return S.parse(raw, err, rc, M, ())
r = P(sent + emit(10, 10, 777, [b"true", b"MK_ALPHA_1"]))
chk("short argv: marker at position 1 found, session complete", r["complete"] and r["marker_events"][0]["marker_positions"] == {"0": [1]})
long = [b"true"] + [b"a%d" % i for i in range(1, 299)] + [b"MK_BETA_2"]
r = P(sent + emit(11, 11, 777, long))
chk("300 arguments (> 16): marker in the LAST argument found", r["complete"] and r["marker_events"][0]["marker_positions"] == {"1": [299]} and r["marker_events"][0]["argc"] == 300)
straddle = [b"true", b"z" * 250 + b"MK_ALPHA_1" + b"z" * 3000 + b"MK_BETA_2"]
r = P(sent + emit(12, 12, 777, straddle))
chk("marker straddling a chunk border and one at byte ~3260 of one long argument found", r["complete"] and r["marker_events"][0]["marker_positions"] == {"0": [1], "1": [1]})
r = P(sent + emit(13, 13, 777, [b"true", b"x", b"MK_ALPHA_1"], syscall=1))
chk("execveat attempt is attributed (syscall=execveat)", r["marker_events"][0]["syscall"] == "execveat")
for L in (0, 1, 255, 256, 257, 511, 512, 513):
    argv = [b"q" * (L - 1)] if L else []
    r = P(sent + emit(14, 14, 777, argv))
    e = [x for x in r["events"] if x["pid"] == 14][0]
    chk(f"block length {L}: complete and argc correct", e["complete"] and e["argc"] == (1 if L else 0))
r = P(sent + emit(15, 15, 777, long, drop_chunk=3))
chk("a MISSING chunk makes the block rejected and the session FAIL", not r["complete"] and r["counters"]["scope_rejected"] == 1)
r = P(sent + emit(16, 16, 999, long, drop_chunk=3))
chk("a missing chunk OUTSIDE the scope is counted but does not fail the scope", r["complete"] and r["counters"]["events_rejected"] == 1)
r = P(sent + b"Lost 7 events\n")
chk("'Lost N events' in the output -> events_lost and FAIL", not r["complete"] and r["counters"]["events_lost"] == 7)
r = P(sent, err=b"Lost 3 events\n")
chk("'Lost N events' on stderr -> events_lost and FAIL", not r["complete"] and r["counters"]["events_lost"] == 3)
r = P(sent + b"WARNING: Failed to probe_read_user: Bad address (-14)\n")
chk("runtime read failure -> detector_errors and FAIL", not r["complete"] and r["counters"]["detector_errors"] == 1)
r = P(emit(2, 2, 777, [b"/bin/true", b"MJCSENTINEL_END_" + N]))
chk("missing START sentinel -> FAIL (absence of events is never a pass)", not r["complete"])
r = P(b"")
chk("no output at all -> FAIL", not r["complete"] and "no events observed" in r["fail_reasons"])
r = P(sent, rc=1)
chk("bpftrace non-zero exit -> FAIL", not r["complete"])
big = [b"true"] + [b"w" * 4000] * 40
r = argvtrace.Session(bpftrace="/bin/false", max_chunks=8); r.ready = True; r.scope.id = 777; r.nonce = S.nonce
x = r.parse(sent + emit(17, 17, 777, big), b"", 0, M, ())
chk("argv block larger than the limit -> rejected (oversize) and FAIL", not x["complete"] and x["counters"]["scope_rejected"] >= 1)
r = P(sent + emit(18, 18, 777, [b"true", b"MK_ALPHA_1"]))
chk("the result never contains argument values", b"MK_ALPHA_1" not in repr(r).encode())
print(f"\n{sum(res)}/{len(res)} parser tests passed"); sys.exit(0 if all(res) else 1)
