#!/usr/bin/env python3
"""MJC Phase 5.29.8 - eBPF argv exposure detector (bpftrace).

Design (replaces the Phase 5.29.7 `join(args.argv)` probe, which printed at most 16 elements and 200 bytes each):
  * tracepoint:syscalls:sys_enter_execve / sys_enter_execveat  -> one "S" record per exec ATTEMPT (pid, tid, cgroup, syscall type, filename)
  * tracepoint:sched:sched_process_exec                       -> after every SUCCESSFUL exec the COMPLETE argv block of the new process
    (mm->arg_start .. mm->arg_end, exactly what /proc/<pid>/cmdline exposes) is copied in fixed-size chunks ("C" records) plus one
    TAIL chunk that ends exactly at arg_end ("T"), framed by "B" (length) and "Z" (chunk count). The tail chunk never reads past
    arg_end (no fault at the top of the stack); for short blocks it starts below arg_start inside the mapped stack (pointer arrays),
    and only its last bytes are used. There is no per-argument limit: any argc, any position, arguments of any length up to the
    block limit (MAX_CHUNKS * CHUNK bytes; larger blocks are counted as REJECTED and make the result FAIL).
  * completeness: every B..Z block is checked (all chunks present, framing intact). bpftrace reports perf-buffer overflow as
    "Lost N events"; helper/read failures are reported with -kk. Loss, rejected blocks, runtime errors, a non-zero bpftrace exit or a
    missing START/END sentinel all make the session FAIL - "no events" is never a PASS.
  * scope: actions run inside a dedicated cgroup v2 (cgroup id = inode of the cgroup directory); completeness is enforced for that
    scope, marker search is done for every process on the machine.
The raw bpftrace output contains argv/env bytes; it is parsed in memory and deleted. Only counters, pids, comms, syscall types,
argument counts and marker POSITIONS are returned - never argument values."""
import os, re, shutil, signal, subprocess, tempfile, time, uuid

CHUNK = 256
MAX_CHUNKS = 512

def program(chunk=CHUNK, max_chunks=MAX_CHUNKS, mutate=None, variant="uptr"):
    p = """
tracepoint:syscalls:sys_enter_execve
{
  printf("S %d %d %llu 0 %s\\n", pid, tid, cgroup, str(args->filename));
}
tracepoint:syscalls:sys_enter_execveat
{
  printf("S %d %d %llu 1 %s\\n", pid, tid, cgroup, str(args->filename));
}
tracepoint:sched:sched_process_exec
{
  $start = (uint64)curtask->mm->arg_start;
  $end = (uint64)curtask->mm->arg_end;
  $len = $end - $start;
  printf("B %d %d %llu %llu %s\\n", pid, tid, cgroup, $len, comm);
  $off = (uint64)0;
  $n = 0;
  while ($off + CHUNKSIZE < $len && $n < MAXCHUNKS) {
    printf("C %d %llu %r\\n", tid, $off, buf(uptr((uint8 *)($start + $off)), CHUNKSIZE));
    $off += CHUNKSIZE;
    $n++;
  }
  printf("T %d %llu %r\\n", tid, $off, buf(uptr((uint8 *)($end - CHUNKSIZE)), CHUNKSIZE));
  printf("Z %d %llu %d\\n", tid, $len, $n);
}
""".replace("CHUNKSIZE", str(chunk)).replace("MAXCHUNKS", str(max_chunks))
    if variant == "plain":   # fallback if this bpftrace rejects uptr() on a cast integer: x86-64 probe_read also reads user memory
        p = p.replace("buf(uptr((uint8 *)($start + $off))", "buf((uint8 *)($start + $off)").replace("buf(uptr((uint8 *)($end - " + str(chunk) + "))", "buf((uint8 *)($end - " + str(chunk) + ")")
    if variant == "dotargs":
        p = p.replace("args->filename", "args.filename")
    if variant.startswith("unroll"):   # fallback without a while loop: unroll(N) bounded head chunks (N <= 100)
        n = min(100, max_chunks)
        p = p.replace("while ($off + %d < $len && $n < %d) {" % (chunk, max_chunks), "unroll(%d) { if ($off + %d < $len) {" % (n, chunk))
        p = p.replace("    $n++;\n  }", "    $n++;\n  } }")
        if variant == "unroll-plain":
            p = p.replace("buf(uptr((uint8 *)($start + $off))", "buf((uint8 *)($start + $off)").replace("buf(uptr((uint8 *)($end - " + str(chunk) + "))", "buf((uint8 *)($end - " + str(chunk) + ")")
    return mutate(p) if mutate else p

VARIANTS = [("uptr", CHUNK), ("plain", CHUNK), ("uptr", 128), ("plain", 128), ("dotargs", 128), ("unroll", 128), ("unroll-plain", 128), ("uptr", 64), ("unroll", 64)]
# environment/flag combinations tried for each variant (first: large perf buffer + read-failure warnings)
ENVSETS = [("pages4096", {"BPFTRACE_PERF_RB_PAGES": "4096", "BPFTRACE_MAX_STRLEN": "1024"}), ("defaults", {})]
FLAGSETS = [("-kk", ["-kk"]), ("noflags", [])]
_WORKING = {}   # (variant, chunk, env, flags) that attached in this process; tried first by later sessions

_HEX = re.compile(rb"\\x([0-9a-fA-F]{2})")
def unescape(b):
    return _HEX.sub(lambda m: bytes([int(m.group(1), 16)]), b)

class Scope:
    """cgroup v2 leaf used to mark the processes of one test action."""
    def __init__(self):
        self.path = None; self.id = None
        try:
            p = f"/sys/fs/cgroup/mjc5298-{uuid.uuid4().hex[:10]}"
            os.mkdir(p); self.path = p; self.id = os.stat(p).st_ino
        except Exception as e:
            self.error = f"{type(e).__name__}"
    def preexec(self):
        if self.path:
            with open(f"{self.path}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    def close(self):
        if self.path:
            for _ in range(50):
                try: os.rmdir(self.path); break
                except OSError: time.sleep(0.1)

class Session:
    def __init__(self, bpftrace=None, prog=None, rb_pages=4096, chunk=CHUNK, max_chunks=MAX_CHUNKS, run_as=None):
        self.bpftrace = bpftrace or shutil.which("bpftrace") or "/usr/bin/bpftrace"
        self.custom = prog is not None
        self.prog = prog if prog is not None else program(chunk, max_chunks)
        self.prog_factory = None if self.custom else (lambda v, c: program(c, max_chunks, variant=v))
        self.rb_pages, self.chunk, self.max_chunks, self.run_as = rb_pages, chunk, max_chunks, run_as
        self.nonce = uuid.uuid4().hex[:12]
        self.scope = Scope()
        self.notes = []; self.proc = None; self.ready = False; self.flags = None

    def _sentinel(self, tag):
        p = subprocess.Popen(["/bin/true", f"MJCSENTINEL_{tag}_{self.nonce}"], preexec_fn=self.scope.preexec)
        p.wait(); return p.pid

    def start(self, timeout=40):
        """attach; tries the program variants in order (only for the built-in program) until the START sentinel is observed"""
        if self.custom:
            cands = [(self.prog, self.chunk, "custom", e, f) for e in ENVSETS[:1] for f in FLAGSETS[:1]]
        else:
            cands = [(self.prog_factory(v, c), c, f"{v}/{c}", e, f) for (v, c) in VARIANTS for e in ENVSETS for f in FLAGSETS]
            if _WORKING.get(id(program)): cands.sort(key=lambda x: (x[2], x[3][0], x[4][0]) != _WORKING[id(program)])
        for prog, chunk, name, (ename, eset), (fname, flags) in cands:
            d = tempfile.mkdtemp(prefix="argvtrace-"); self.dir = d
            self.out, self.err, self.pf = f"{d}/out", f"{d}/err", f"{d}/prog.bt"
            open(self.pf, "w").write(prog); self.prog, self.chunk = prog, chunk
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **eset}
            if self.rb_pages != 4096: env["BPFTRACE_PERF_RB_PAGES"] = str(self.rb_pages)   # explicit request (overflow control)
            cmd = [self.bpftrace, *flags, "-o", self.out, self.pf]
            if self.run_as: cmd = ["setpriv", f"--reuid={self.run_as}", "--regid=nogroup", "--clear-groups"] + cmd
            try:
                self.proc = subprocess.Popen(cmd, env=env, stdout=open(f"{d}/stdout", "wb"), stderr=open(self.err, "wb"))
            except OSError as e:
                self.notes.append(f"start failed: {type(e).__name__}"); self.proc = None; return False
            t0 = time.time()
            while time.time() - t0 < timeout:
                if self.proc.poll() is not None: break
                self._sentinel("START")
                time.sleep(0.2)
                try:
                    if f"MJCSENTINEL_START_{self.nonce}".encode() in open(self.out, "rb").read(): self.ready = True; break
                except FileNotFoundError: pass
            if self.ready:
                self.notes.append(f"program variant {name} env={ename} flags={fname}"); self.flags = fname
                if name.startswith("unroll"): self.max_chunks = min(100, self.max_chunks)
                if not self.custom: _WORKING[id(program)] = (name, ename, fname)
                return True
            err = [l for l in open(self.err, "rb").read().decode("latin1", "replace").strip().splitlines() if "is deprecated" not in l]
            self.notes.append(f"variant {name} env={ename} flags={fname} not ready (exit={self.proc.poll()}): " + " | ".join(err)[:400])
            if self.proc.poll() is None: self.proc.kill(); self.proc.wait()
            shutil.rmtree(d, ignore_errors=True)
        self.notes.append("detector not ready (no START sentinel observed)")
        self.dir = tempfile.mkdtemp(prefix="argvtrace-"); self.err = f"{self.dir}/err"
        return False

    def run(self, cmd, env=None, **kw):
        """run an action inside the scope cgroup"""
        return subprocess.run(cmd, env=env, preexec_fn=self.scope.preexec, **kw)

    def popen(self, cmd, **kw):
        return subprocess.Popen(cmd, preexec_fn=self.scope.preexec, **kw)

    def stop(self, markers, exclude_pids=()):
        end_pid = None
        if self.proc and self.proc.poll() is None:
            end_pid = self._sentinel("END"); time.sleep(1.5)
            self.proc.send_signal(signal.SIGINT)
            try: self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired: self.proc.kill(); self.proc.wait(); self.notes.append("bpftrace did not stop on SIGINT")
        rc = self.proc.returncode if self.proc else None
        raw = b""; errtxt = b""
        for f in ("out", "stdout"):
            try: raw += open(f"{self.dir}/{f}", "rb").read()
            except FileNotFoundError: pass
        try: errtxt = open(self.err, "rb").read()
        except FileNotFoundError: pass
        res = self.parse(raw, errtxt, rc, markers, exclude_pids)
        shutil.rmtree(self.dir, ignore_errors=True)   # raw output contains argv/env bytes: never kept
        self.scope.close()
        return res

    def parse(self, raw, errtxt, rc, markers, exclude_pids):
        c = {"exec_attempts": 0, "events_observed": 0, "events_complete": 0, "events_rejected": 0, "args_inspected": 0,
             "events_lost": 0, "detector_errors": 0, "scope_events": 0, "scope_rejected": 0, "chunks": 0, "warnings_other": 0}
        blocks, cur, last_s, findings = [], {}, {}, []
        start_seen = end_seen = False
        mk = [m.encode() for m in markers]
        for line in raw.split(b"\n"):
            if not line: continue
            m = re.match(rb"Lost (\d+) events", line)
            if m: c["events_lost"] += int(m.group(1)); continue
            if line.startswith(b"WARNING") or line.startswith(b"ERROR") or b"Failed to" in line:
                c["detector_errors" if (b"Failed" in line or line.startswith(b"ERROR")) else "warnings_other"] += 1; continue
            t = line[:2]
            if t == b"S ":
                parts = line.split(b" ", 5)
                if len(parts) < 5: c["events_rejected"] += 1; continue
                c["exec_attempts"] += 1
                last_s[parts[2]] = (int(parts[4]), parts[5] if len(parts) > 5 else b"")
            elif t == b"B ":
                parts = line.split(b" ", 5)
                tid = parts[2]
                if tid in cur: blocks.append(cur.pop(tid) | {"complete": False, "why": "unterminated"})
                sc, fn = last_s.pop(tid, (None, b""))
                cur[tid] = {"pid": int(parts[1]), "tid": int(tid), "cg": int(parts[3]), "len": int(parts[4]), "comm": (parts[5] if len(parts) > 5 else b"").decode("latin1"),
                            "syscall": {0: "execve", 1: "execveat", None: "unknown"}[sc], "filename": os.path.basename(fn.decode("latin1")) if fn else "", "data": [], "offs": []}
            elif t == b"C ":
                parts = line.split(b" ", 3)
                tid = parts[1]
                if tid not in cur: c["events_rejected"] += 1; continue
                cur[tid]["offs"].append(int(parts[2])); cur[tid]["data"].append(unescape(parts[3]) if len(parts) > 3 else b""); c["chunks"] += 1
            elif t == b"T ":
                parts = line.split(b" ", 3)
                tid = parts[1]
                if tid not in cur: c["events_rejected"] += 1; continue
                cur[tid]["tail"] = (int(parts[2]), unescape(parts[3]) if len(parts) > 3 else b""); c["chunks"] += 1
            elif t == b"Z ":
                parts = line.split(b" ")
                tid = parts[1]
                if tid not in cur: c["events_rejected"] += 1; continue
                b = cur.pop(tid); n = int(parts[3])
                full = max(0, -(-b["len"] // self.chunk) - 1)          # number of full head chunks needed before the tail
                tail = b.pop("tail", None)
                oversize = full > self.max_chunks
                ok = (not oversize and n == full and n == len(b["data"]) and b["offs"] == [i * self.chunk for i in range(n)]
                      and tail is not None and tail[0] == n * self.chunk and len(tail[1]) == self.chunk)
                if ok:
                    rest = b["len"] - n * self.chunk                      # bytes still missing after the head chunks (1..CHUNK)
                    b["data"].append(tail[1][self.chunk - rest:] if rest > 0 else b"")
                b["complete"] = ok; b["why"] = "" if ok else ("oversize" if oversize else "missing chunks/tail")
                blocks.append(b)
        for b in cur.values(): blocks.append(b | {"complete": False, "why": "unterminated"})
        for b in blocks:
            c["events_observed"] += 1
            data = b"".join(b.pop("data"))[: b["len"]]; b.pop("offs")
            argv = data.split(b"\0")
            if argv and argv[-1] == b"": argv = argv[:-1]
            b["argc"] = len(argv)
            if b["complete"]: c["events_complete"] += 1; c["args_inspected"] += len(argv)
            else: c["events_rejected"] += 1
            in_scope = self.scope.id is None or b["cg"] == self.scope.id
            if in_scope:
                c["scope_events"] += 1
                if not b["complete"]: c["scope_rejected"] += 1
            if b"MJCSENTINEL_START_" + self.nonce.encode() in data: start_seen = True
            if b"MJCSENTINEL_END_" + self.nonce.encode() in data: end_seen = True
            pos = {}
            for i, a in enumerate(argv):
                for j, m in enumerate(mk):
                    if m in a: pos.setdefault(j, []).append(i)
            b["marker_positions"] = {str(k): v for k, v in pos.items()}
            b["in_scope"] = in_scope
            b["sentinel"] = b"MJCSENTINEL_" in data
            del data, argv
        if rc not in (0, None): c["detector_errors"] += 1; self.notes.append(f"bpftrace exit status {rc}")
        if errtxt.strip():
            for l in errtxt.splitlines():
                m = re.match(rb"\s*Lost (\d+) events", l)
                if m: c["events_lost"] += int(m.group(1)); continue
                if re.search(rb"(?i)error|failed|cannot|permission|denied", l): c["detector_errors"] += 1
        if not self.ready: c["detector_errors"] += 1
        c["start_sentinel_seen"], c["end_sentinel_seen"] = start_seen, end_seen
        c["read_error_reporting"] = getattr(self, "flags", "-kk") == "-kk"
        reasons = []
        if not start_seen: reasons.append("START sentinel not observed")
        if not end_seen: reasons.append("END sentinel not observed")
        if c["events_lost"]: reasons.append("events lost")
        if c["detector_errors"]: reasons.append("detector errors")
        if c["scope_rejected"]: reasons.append("incomplete/oversize argv block in scope")
        if c["events_observed"] == 0: reasons.append("no events observed")
        events = [{k: b[k] for k in ("pid", "tid", "cg", "comm", "syscall", "filename", "argc", "complete", "why", "in_scope", "sentinel", "marker_positions")} for b in blocks]
        hits = [e for e in events if e["marker_positions"]]
        return {"counters": c, "complete": not reasons, "fail_reasons": reasons, "notes": self.notes, "scope_cgroup": self.scope.id,
                "events": events, "marker_events": hits, "excluded_pids": list(exclude_pids)}
