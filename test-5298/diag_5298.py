#!/usr/bin/env python3
"""Phase 5.29.8 preflight diagnosis: compiles/attaches small bpftrace programs that isolate each feature of the detector and prints
only the exit status and stderr (never trace output, so no argv of any process is printed)."""
import os, subprocess, tempfile, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import argvtrace
T = "tracepoint:sched:sched_process_exec"
progs = {
 "d1-exec-tracepoint": T + ' { printf("%d\\n", pid); }',
 "d2-curtask-mm": T + ' { printf("%llu\\n", (uint64)curtask->mm->arg_start); }',
 "d3-cgroup-comm": T + ' { printf("%llu %s\\n", cgroup, comm); }',
 "d4-buf-uptr-cast": T + ' { $s = (uint64)curtask->mm->arg_end; printf("%r\\n", buf(uptr((uint8 *)($s - 64)), 64)); }',
 "d5-buf-plain-cast": T + ' { $s = (uint64)curtask->mm->arg_end; printf("%r\\n", buf((uint8 *)($s - 64), 64)); }',
 "d6-while": T + ' { $i = 0; while ($i < 8) { $i++; } printf("%d\\n", $i); }',
 "d7-syscall-args-arrow": 'tracepoint:syscalls:sys_enter_execve { printf("%s\\n", str(args->filename)); }',
 "d8-syscall-args-dot": 'tracepoint:syscalls:sys_enter_execve { printf("%s\\n", str(args.filename)); }',
}
for v, c in argvtrace.VARIANTS: progs[f"full-{v}-{c}"] = argvtrace.program(c, variant=v)
for envname, env in (("pages4096", {"BPFTRACE_PERF_RB_PAGES": "4096", "BPFTRACE_MAX_STRLEN": "1024"}), ("defaults", {})):
    for flag in (["-kk"], []):
        for name, p in progs.items():
            if envname != "pages4096" and not name.startswith(("d1", "full-uptr-256")): continue
            if flag == [] and not name.startswith(("d1", "full")): continue
            f = tempfile.NamedTemporaryFile("w", suffix=".bt", delete=False); f.write(p + '\ninterval:s:2 { exit(); }\n'); f.close()
            trig = subprocess.Popen(["sh", "-c", "for i in 1 2 3 4 5 6; do /bin/true; sleep 0.3; done"])
            r = subprocess.run(["timeout", "25", "bpftrace", *flag, f.name], env={"PATH": os.environ["PATH"], **env}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            trig.wait(); os.unlink(f.name)
            err = " | ".join(l for l in r.stderr.strip().splitlines() if "deprecated" not in l)[:500]
            print(f"{name:28s} env={envname:9s} flags={' '.join(flag) or '-':4s} rc={r.returncode} {err}", flush=True)
