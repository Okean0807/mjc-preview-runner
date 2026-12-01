#!/usr/bin/env python3
"""Positive-control generator (Phase 5.29.8). The markers are derived from MJC_SEED in the environment, so this program's OWN argv
never contains a marker. Each mode performs exec patterns with markers at known positions. Exit 0 when all children exited."""
import os, sys, time
SEED = os.environ["MJC_SEED"]
def mk(k): return "FAKE" + "_ARGV_MARKER_" + str(5000 + 298) + "_" + SEED + "_" + str(k)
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
mode = sys.argv[1]
pids = []
if mode == "p1":   pids.append(child(["true", mk(0)]))                                            # first argument
elif mode == "p2": pids.append(child(["true"] + [f"a{i}" for i in range(1, 20)] + [mk(0)] + [f"b{i}" for i in range(20)]))  # position 20 of 40
elif mode == "p3": pids.append(child(["true"] + [f"a{i}" for i in range(1, 299)] + [mk(0)]))      # last of 300
elif mode == "p4": pids.append(child(["true", "x", mk(0)], fexec=True))                             # execveat
elif mode == "p5":                                                                                  # several markers in one argv (3, 17, 249)
    a = ["true"] + [f"a{i}" for i in range(1, 250)]; a[3] = mk(0); a[17] = mk(1); a[249] = mk(2); pids.append(child(a))
elif mode == "p6":
    for i in range(50): p = child(["true", mk(i)]); os.waitpid(p, 0)                              # 50 short-lived (ms) processes, sequential
elif mode == "p7":
    for i in range(20): pids.append(child(["true", "y", mk(i)]))                                    # 20 parallel processes
elif mode == "p8":                                                                                  # long argument: marker at byte 3000 and one straddling the 256-byte chunk border
    long = "z" * 250 + mk(0) + "z" * (3000 - 250 - len(mk(0))) + mk(1) + "z" * 2000; pids.append(child(["true", long]))
elif mode == "burst":                                                                               # overflow: 300 parallel execs with ~120 KiB argv each
    for i in range(300): pids.append(child(["true"] + ["q" * 4000] * 30 + [mk(i)]))
else: sys.exit(2)
for p in pids: os.waitpid(p, 0)
