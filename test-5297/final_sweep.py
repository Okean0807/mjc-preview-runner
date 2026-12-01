#!/usr/bin/env python3
"""Phase 5.29.7 final sweep: searches the runner for the FAKE markers (assembled here at runtime; raw, base64, hex, URL-encoded) in every regular
file under RUNNER_TEMP (incl. GitHub's step-summary/output/env command files), /tmp, /run, /dev/shm, /opt/mjc and the job workspace. Prints only
counts and paths, never a value. --file F checks one file only. Exit 1 on any hit."""
import base64, os, sys, urllib.parse
Y = str(5000 + 297)
vals = ["FAKE" + "_" + n + "_MARKER_" + Y for n in ("A_EMAIL", "A_PASSWORD", "B_EMAIL", "B_PASSWORD", "PREVIEW_KEY")]
needles = set()
for v in vals:
    needles |= {v.encode(), base64.b64encode(v.encode()), v.encode().hex().encode(), urllib.parse.quote(v).encode(), v.encode("utf-16le")}
def scan_file(p):
    try:
        b = open(p, "rb").read()
        return any(n in b for n in needles)
    except Exception:
        return False
if len(sys.argv) == 3 and sys.argv[1] == "--file":
    hit = scan_file(sys.argv[2]); print(f"summary check: {'MARKER FOUND' if hit else 'clean'}"); sys.exit(1 if hit else 0)
here = os.path.dirname(os.path.abspath(__file__))
roots = [os.environ.get("RUNNER_TEMP", "/home/runner/work/_temp"), "/tmp", "/run", "/dev/shm", "/opt/mjc", os.environ.get("GITHUB_WORKSPACE", "/home/runner/work")]
hits, n = [], 0
for r in roots:
    for dp, dn, fn in os.walk(r):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 100_000_000: continue
            n += 1
            if scan_file(p): hits.append(p)
print(f"final sweep: {n} files scanned under {len(roots)} roots; files containing a marker: {len(hits)}")
for h in hits: print("  HIT:", h)
sys.exit(1 if hits else 0)
