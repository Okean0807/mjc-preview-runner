#!/usr/bin/env python3
"""MJC Phase 5.29.8 - independent strace cross-validation of exec argv (execve + execveat), parsed from `strace -f -xx` output.
Returns per exec: pid, syscall, filename (basename), argc, result (0 / errno) and marker POSITIONS - never values. The raw trace is deleted."""
import os, re, shutil, subprocess, tempfile

STR = rb'"((?:\\x[0-9a-f]{2})*)"'
def _hex(s): return bytes.fromhex(s.replace(b"\\x", b"").decode()) if s else b""

def parse(raw, markers):
    mk = [m.encode() for m in markers]
    pending, out = {}, []
    for line in raw.split(b"\n"):
        m = re.match(rb"^(\d+)\s+(execve|execveat)\((.*)$", line)
        if m:
            pid, sc, rest = int(m.group(1)), m.group(2).decode(), m.group(3)
            if sc == "execve":
                fm = re.match(STR, rest); fname = _hex(fm.group(1)) if fm else b""; after = rest[fm.end():] if fm else rest
            else:
                fm = re.match(rb"(\d+|AT_FDCWD),\s*" + STR, rest); fname = _hex(fm.group(2)) if fm else b""; after = rest[fm.end():] if fm else rest
            am = re.search(rb"\[((?:" + STR + rb"(?:,\s*)?)*)\]", after)
            argv = [_hex(x) for x in re.findall(STR, am.group(1))] if am else []
            truncated = bool(am and am.group(0).endswith(b"...]"))
            ev = {"pid": pid, "syscall": sc, "filename": os.path.basename(fname.decode("latin1")) if fname else "", "argc": len(argv), "parsed": am is not None and not truncated}
            pos = {}
            for i, a in enumerate(argv):
                for j, x in enumerate(mk):
                    if x in a: pos.setdefault(str(j), []).append(i)
            ev["marker_positions"] = pos
            if b"<unfinished ...>" in line: pending[pid] = ev; continue
            r = re.search(rb"\)\s*=\s*(-?\d+)", line)
            ev["result"] = int(r.group(1)) if r else None
            out.append(ev); continue
        m = re.match(rb"^(\d+)\s+<\.\.\. (execve|execveat) resumed>.*=\s*(-?\d+)", line)
        if m and int(m.group(1)) in pending:
            ev = pending.pop(int(m.group(1))); ev["result"] = int(m.group(3)); out.append(ev); continue
        # an exec by a non-leader thread is reported with the thread id, the new image then gets the tgid ("+++ superseded by execve")
    for ev in pending.values(): ev["result"] = None; out.append(ev)
    return out

def run(session_run, cmd, markers, env=None):
    """run `cmd` under strace (inside the caller's scope via session_run); returns (events, strace_pid, returncode)"""
    d = tempfile.mkdtemp(prefix="stracev-"); f = f"{d}/trace"
    st = shutil.which("strace") or "/usr/bin/strace"
    p = session_run([st, "-f", "-qq", "-xx", "-s", "1000000", "-e", "trace=execve,execveat", "-o", f, "--", *cmd], env=env, capture_output=True)
    try: raw = open(f, "rb").read()
    except FileNotFoundError: raw = b""
    shutil.rmtree(d, ignore_errors=True)   # contains argv values: never kept
    return parse(raw, markers), p.returncode
