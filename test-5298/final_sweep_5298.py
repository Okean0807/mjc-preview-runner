#!/usr/bin/env python3
"""Phase 5.29.8 final sweep: looks for ANY fake marker of phases 5.29.7/5.29.8 (pattern assembled at runtime; also the base64 forms of
the fixed marker prefixes at all three alignments) in every regular file under RUNNER_TEMP (incl. GitHub's summary/output/env command
files), /tmp, /run, /dev/shm, /opt/mjc and the workspace. Prints counts/paths only. --file F checks one file. Exit 1 on any hit."""
import base64, os, re, sys
P = "FAKE" + "_" + "[A-Z0-9_]*" + "MARKER" + "_" + "(?:" + str(5000 + 297) + "|" + str(5000 + 298) + ")"
RX = re.compile(P.encode())
prefixes = ["FAKE" + "_ARGV_MARKER_" + str(5000 + 298) + "_"] + ["FAKE" + "_" + n + "_MARKER_" + y for n in ("A_EMAIL", "A_PASSWORD", "B_EMAIL", "B_PASSWORD", "PREVIEW_KEY") for y in (str(5297), str(5298))]
B64 = set()
for p in prefixes:
    raw = p.encode()
    for o in range(3):
        s = base64.b64encode(b"\0" * o + raw).decode(); s = s[[0, 2, 3][o]: len(s) - 4]
        if len(s) >= 12: B64.add(s.encode())
def hit(b): return bool(RX.search(b)) or any(x in b for x in B64)
if len(sys.argv) == 3 and sys.argv[1] == "--file":
    h = hit(open(sys.argv[2], "rb").read()); print("summary check:", "MARKER FOUND" if h else "clean"); sys.exit(1 if h else 0)
roots = [os.environ.get("RUNNER_TEMP", "/home/runner/work/_temp"), "/tmp", "/run", "/dev/shm", "/opt/mjc", os.environ.get("GITHUB_WORKSPACE", "/home/runner/work")]
hits, n = [], 0
for r in roots:
    for dp, dn, fn in os.walk(r):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 100_000_000: continue
            n += 1
            try:
                if hit(open(p, "rb").read()): hits.append(p)
            except Exception: pass
print(f"final sweep: {n} files scanned under {len(roots)} roots; files containing a marker: {len(hits)}")
for h in hits: print("  HIT:", h)
sys.exit(1 if hits else 0)
