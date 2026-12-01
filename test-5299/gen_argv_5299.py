#!/usr/bin/env python3
"""MJC Phase 5.29.9 - positive-control generator. Markers are derived from MJC_SEED (environment), so this program's OWN argv
never contains a marker. Every mode execs /bin/true (ELF) with markers at the positions documented in run_5299.EXPECT.
Exit 0 when all children exited with 0."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from markers import mk as _mk, width, env_seed
SEED = env_seed(); W = width(SEED)
def mk(k): return _mk(SEED, k)
TRUE = "/bin/true"

def child(argv, fexec=False):
    pid = os.fork()
    if pid == 0:
        try:
            if fexec:
                fd = os.open(TRUE, os.O_RDONLY); os.execve(fd, argv, {})          # glibc fexecve -> execveat(fd, "", ..., AT_EMPTY_PATH)
            else:
                os.execve(TRUE, argv, {})
        finally:
            os._exit(127)
    return pid

def p3_argv():   # 300 arguments, ~13.4 KiB block (4 chunks of 4096), marker in the LAST argument
    return ["true"] + ["a%03d" % i + "x" * 40 for i in range(1, 299)] + [mk(0)]

def p5_argv():   # 250 arguments, ~8.8 KiB (3 chunks): markers at 3, 17, 249 and two inside argument 100
    a = ["true"] + ["m%03d" % i + "y" * 30 for i in range(1, 250)]
    a[3] = mk(0); a[17] = mk(1); a[249] = mk(2); a[100] = "pre" + mk(3) + "mid" + mk(4)
    return a

def p8a_argv():  # one long argument; block offsets: marker 0 straddles 4096, marker 1 starts at 8192, marker 2 ends at 12288
    L = bytearray(b"z" * 14000)
    for k, off in ((0, 4076), (1, 8187), (2, 12288 - W - 5)):
        L[off:off + W] = mk(k).encode()
    return ["true", L.decode()]

def p8b_argv():  # argument 1 ends exactly at the first chunk border (its NUL is byte 4095); marker 3 is argument 2 at block offset 4096
    return ["true", "z" * (4096 - 5 - 1), mk(3)]

def burst_argv(i):  # ~32 KiB block (8 chunks), marker in argument 9
    return ["true"] + ["q" * 4000] * 8 + [mk(i)]

mode = sys.argv[1]
pids = []
if mode == "p1":   pids.append(child(["true", mk(0)]))
elif mode == "p2": pids.append(child(["true"] + [f"a{i}" for i in range(1, 20)] + [mk(0)] + [f"b{i}" for i in range(20)]))
elif mode == "p3": pids.append(child(p3_argv()))
elif mode == "p4": pids.append(child(["true", "x", mk(0)], fexec=True))
elif mode == "p5": pids.append(child(p5_argv()))
elif mode == "p6":
    for i in range(50):
        p = child(["true", mk(i)]); _, st = os.waitpid(p, 0)
        if st != 0: sys.exit(1)
elif mode == "p7":
    for i in range(20): pids.append(child(["true", "y", mk(i)]))
elif mode == "p8":
    p = child(p8a_argv()); _, st = os.waitpid(p, 0)
    if st != 0: sys.exit(1)
    pids.append(child(p8b_argv()))
elif mode == "p9":
    for i in range(100): pids.append(child(burst_argv(i)))
else: sys.exit(2)
bad = 0
for p in pids:
    _, st = os.waitpid(p, 0); bad += st != 0
sys.exit(1 if bad else 0)
