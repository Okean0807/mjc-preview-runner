#!/usr/bin/env python3
"""MJC Phase 5.29.9 - user-space side of the libbpf exec argv detector (loader: argvexec, BPF: argvexec.bpf.c).

Session.start() runs the loader (record stream on a PIPE, never a file), waits for READY (checks the record layout), then execs
the START sentinel inside the session's cgroup-v2 scope. Session.stop() execs the END sentinel, stops the loader (SIGTERM ->
drain -> final counters record) and parses everything in memory. argv bytes are only held in memory (event["_argv"]) for the
caller's cross-validation and are deleted by Session.forget(); results contain ids, pids, counters, paths and marker POSITIONS.

Session-level FAIL reasons (absence of events or any doubt is never a pass) - see REASONS. Test-only detector mutations are
selected with mut={"DM3", "DM4", "DM5", "DM6"} (user-space) or a mutated BPF object (DM1, DM2, DM7)."""
import os, signal, struct, subprocess, threading, time, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
CHUNK, MAX_CHUNKS = 4096, 512
F_EXEC = struct.Struct("<2I4Q4I2iIiIi3i3I2Q16s256s256s256s")
F_CHUNK = struct.Struct("<2IQIiII")
F_END = struct.Struct("<2IQ4I")
F_FAIL = struct.Struct("<2I3QIiIi3iI256s")
F_ANOM = struct.Struct("<2I3Q2Iq")
F_PROG = struct.Struct("<2I48s3Q")
NCTR = 16
F_CTR = struct.Struct("<2IQ%dQ" % NCTR)
SIZES = {"exec": F_EXEC.size, "chunk": F_CHUNK.size + CHUNK, "end": F_END.size, "fail": F_FAIL.size, "anom": F_ANOM.size, "progstat": F_PROG.size}
ENTRIES = ("fentry", "rawtp", "tp")
DEFAULT_ENTRY = "fentry"
CTR = ["enter", "exec", "unmatched", "failed", "rb_drop", "read_err_argv", "read_err_enter", "oversize", "overwrite", "stale",
       "exit0_pending", "map_full", "chunks", "faults", "exit_fail_nopend", "ends"]
ANOM = {1: "overwrite", 2: "exit0_pending", 3: "stale_at_exit", 4: "map_full", 5: "exit_fail_nopend"}
SC = {0: "execve", 1: "execveat", 9: "none"}

R_NOT_READY = "detector not ready"
R_EXIT = "detector exit status != 0"
R_ERRTXT = "detector error output"
R_NO_CTR = "no final counters record"
R_MALFORMED = "malformed record stream"
R_LOSS = "events lost (ring buffer reserve failures)"
R_READ = "argv read errors"
R_CONSIST = "counter/record mismatch"
R_START = "START sentinel not observed"
R_END = "END sentinel not observed"
R_INCOMPLETE = "incomplete argv block in scope"
R_INCOMPLETE_OUT = "incomplete argv block outside scope"
R_UNMATCHED = "unmatched exec in scope (no syscall entry linked)"
R_ANOM = "linkage anomaly in scope"
R_ENTRY_READ = "syscall-entry read error in scope"
R_OUT = "unexplained unmatched exec / anomaly outside scope"
R_MAPFULL = "pending map full"
R_NOEV = "no events observed"
R_MISSES = "BPF program invocations missed (recursion_misses)"
R_PSTATS = "BPF program statistics missing"
REASONS = [R_NOT_READY, R_EXIT, R_ERRTXT, R_NO_CTR, R_MALFORMED, R_LOSS, R_READ, R_CONSIST, R_START, R_END, R_INCOMPLETE,
           R_INCOMPLETE_OUT, R_UNMATCHED, R_ANOM, R_ENTRY_READ, R_OUT, R_MAPFULL, R_NOEV, R_MISSES, R_PSTATS]

def _s(b): return b.split(b"\0", 1)[0]

def cgroup2_root():
    for line in open("/proc/self/mounts"):
        f = line.split()
        if len(f) > 2 and f[2] == "cgroup2": return f[1]
    raise RuntimeError("no cgroup2 mount")

class Scope:
    """cgroup v2 leaf marking the processes of one test action (bpf_get_current_cgroup_id() == inode of the directory)"""
    def __init__(self):
        self.path = os.path.join(cgroup2_root(), f"mjc5299-{uuid.uuid4().hex[:10]}")
        os.mkdir(self.path); self.id = os.stat(self.path).st_ino
    def preexec(self):
        with open(f"{self.path}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    def close(self):
        for _ in range(100):
            try: os.rmdir(self.path); return
            except OSError: time.sleep(0.1)

class Session:
    def __init__(self, build, obj="argvexec.bpf.o", loader=None, rb_bytes=1 << 26, fault="none", fault_idx=0, stall_ms=0,
                 run_as=None, mut=(), entry=None):
        self.entry = entry or DEFAULT_ENTRY
        self.build = build
        self.obj = obj if os.path.isabs(obj) else os.path.join(build, obj)
        self.loader = loader or os.path.join(build, "argvexec")
        self.rb_bytes, self.fault, self.fault_idx, self.stall_ms, self.run_as = rb_bytes, fault, fault_idx, stall_ms, run_as
        self.mut = set(mut)
        self.nonce = uuid.uuid4().hex[:12]
        self.scope = Scope()
        self.proc = None; self.ready = False; self.ready_line = ""; self.t_ready_ns = None
        self._out = bytearray(); self._err = []; self._threads = []; self.notes = []

    # ---- process control ----
    def _reader_out(self):
        while True:
            b = self.proc.stdout.read(1 << 20)
            if not b: break
            self._out += b
    def _reader_err(self):
        for line in self.proc.stderr:
            self._err.append(line.decode("latin1", "replace").rstrip("\n"))

    def start(self, skip_start=False, timeout=60):
        cmd = [self.loader, self.obj, "--entry", self.entry, "--rb-bytes", str(self.rb_bytes), "--fault", self.fault, "--fault-cgid", str(self.scope.id),
               "--fault-idx", str(self.fault_idx), "--stall-ms", str(self.stall_ms)]
        if self.run_as:
            cmd = ["setpriv", f"--reuid={self.run_as}", "--regid=nogroup", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all"] + cmd
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as e:
            self.notes.append(f"loader could not be started: {type(e).__name__}"); return False
        for f in (self._reader_out, self._reader_err):
            t = threading.Thread(target=f, daemon=True); t.start(); self._threads.append(t)
        t0 = time.time()
        while time.time() - t0 < timeout:
            r = [l for l in self._err if l.startswith("READY ")]
            if r:
                self.ready_line = r[0]; self.t_ready_ns = time.monotonic_ns()
                kv = dict(x.split("=", 1) for x in r[0].split()[1:] if "=" in x)
                want = {k: str(v) for k, v in SIZES.items()}
                got = {k: kv.get(k) for k in SIZES}
                if got != want or kv.get("nctr") != str(NCTR) or kv.get("chunk_bytes") != str(CHUNK) or kv.get("max_chunks") != str(MAX_CHUNKS):
                    self.notes.append(f"record layout mismatch: loader {got} parser {want}")
                else:
                    self.ready = True
                break
            if self.proc.poll() is not None: break
            time.sleep(0.05)
        if not self.ready:
            self.notes.append("detector not ready")
            return False
        if not skip_start: self._sentinel("START")
        return True

    def _sentinel(self, tag):
        p = subprocess.Popen(["/bin/true", f"MJCSENTINEL_{tag}_{self.nonce}"], preexec_fn=self.scope.preexec); p.wait()

    def run(self, cmd, **kw): return subprocess.run(cmd, preexec_fn=self.scope.preexec, **kw)
    def popen(self, cmd, **kw): return subprocess.Popen(cmd, preexec_fn=self.scope.preexec, **kw)

    def stop(self, matcher, harness_tids=(), skip_end=False):
        if self.proc and self.proc.poll() is None:
            if self.ready and not skip_end: self._sentinel("END")
            time.sleep(0.3)
            self.proc.send_signal(signal.SIGTERM)
            try: self.proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait(); self.notes.append("loader did not stop on SIGTERM")
        for t in self._threads: t.join(timeout=30)
        rc = self.proc.returncode if self.proc else None
        raw = bytes(self._out); self._out = bytearray()
        try:
            return self.parse(raw, rc, matcher, set(harness_tids))
        finally:
            del raw
            self.scope.close()

    # ---- parsing ----
    def parse(self, raw, rc, matcher, harness_tids):
        mut = self.mut
        n_exec = n_chunk = n_end = n_fail = n_anom = n_prog = 0; malformed = 0; counters = None; pstats = []
        evs, fails, anoms, orphans = {}, [], [], 0
        off = 0
        while off < len(raw):
            if off + 4 > len(raw): malformed += 1; break
            (ln,) = struct.unpack_from("<I", raw, off); d = raw[off + 4: off + 4 + ln]; off += 4 + ln
            if len(d) != ln or ln < 4: malformed += 1; break
            (t,) = struct.unpack_from("<I", d, 0)
            if t == 1 and ln == SIZES["exec"]:
                f = F_EXEC.unpack(d); n_exec += 1
                (_, sc, seq, enter_seq, ts, cgid, old_tid, pid, tgid, matched, dirfd, flags, enter_argc, argc_rc, argc_trunc, fname_rc,
                 bprm_argc, bfname_rc, interp_rc, nchunks, oversize, _p, arg_start, arg_len, comm, fname, bfname, interp) = f
                evs[seq] = {"seq": seq, "enter_seq": enter_seq, "ts": ts, "cgid": cgid, "old_tid": old_tid, "pid": pid, "tgid": tgid,
                            "matched": bool(matched), "syscall": SC.get(sc, f"?{sc}"), "dirfd": dirfd, "flags": flags,
                            "enter_argc": enter_argc, "enter_argc_rc": argc_rc, "enter_argc_trunc": bool(argc_trunc), "fname_rc": fname_rc,
                            "bprm_argc": bprm_argc, "bfname_rc": bfname_rc, "interp_rc": interp_rc, "nchunks": nchunks, "oversize": bool(oversize),
                            "arg_len": arg_len, "comm": _s(comm).decode("latin1"), "entry_fname": _s(fname).decode("latin1"),
                            "bprm_filename": _s(bfname).decode("latin1"), "interp": _s(interp).decode("latin1"),
                            "_chunks": {}, "_dup": 0, "_end": None}
            elif t == 2 and ln == SIZES["chunk"]:
                _, idx, seq, tid, crc, clen, _p = F_CHUNK.unpack_from(d, 0); n_chunk += 1
                e = evs.get(seq)
                if e is None: orphans += 1; continue
                if idx in e["_chunks"]: e["_dup"] += 1; continue
                e["_chunks"][idx] = (crc, clen, d[F_CHUNK.size:F_CHUNK.size + min(clen, CHUNK)])
            elif t == 3 and ln == SIZES["end"]:
                _, emitted, seq, tid, rerr, drops, _p = F_END.unpack(d); n_end += 1
                e = evs.get(seq)
                if e is None: orphans += 1; continue
                e["_end"] = {"emitted": emitted, "read_errors": rerr, "drops": drops}
            elif t == 4 and ln == SIZES["fail"]:
                _, sc, seq, enter_seq, cgid, tid, ret, enter_argc, argc_rc, dirfd, flags, fname_rc, argc_trunc, fname = F_FAIL.unpack(d); n_fail += 1
                fails.append({"seq": seq, "enter_seq": enter_seq, "cgid": cgid, "tid": tid, "syscall": SC.get(sc, f"?{sc}"), "ret": ret,
                              "enter_argc": enter_argc, "enter_argc_rc": argc_rc, "enter_argc_trunc": bool(argc_trunc), "dirfd": dirfd,
                              "flags": flags, "fname_rc": fname_rc, "entry_fname": _s(fname).decode("latin1")})
            elif t == 5 and ln == SIZES["anom"]:
                _, kind, seq, cgid, ts, tid, sc, aux = F_ANOM.unpack(d); n_anom += 1
                anoms.append({"kind": ANOM.get(kind, f"?{kind}"), "seq": seq, "cgid": cgid, "ts": ts, "tid": tid, "syscall": SC.get(sc, f"?{sc}"), "aux": aux})
            elif t == 7 and ln == SIZES["progstat"]:
                _, idx, name, run_cnt, run_ns, misses = F_PROG.unpack(d); n_prog += 1
                pstats.append({"program": _s(name).decode("latin1"), "run_cnt": run_cnt, "run_time_ns": run_ns, "recursion_misses": misses})
            elif t == 6 and ln == F_CTR.size:
                v = F_CTR.unpack(d); counters = dict(zip(CTR, v[3:])); counters["loader_records"] = v[2]
            else:
                malformed += 1
        sid = self.scope.id
        start_tag = f"MJCSENTINEL_START_{self.nonce}".encode(); end_tag = f"MJCSENTINEL_END_{self.nonce}".encode()
        start_seen = end_seen = False
        events = []
        for seq in sorted(evs):
            e = evs[seq]; why = []
            ch = e.pop("_chunks"); dup = e.pop("_dup"); end = e.pop("_end"); n = e["nchunks"]
            if e["oversize"]: why.append("oversize")
            if end is None: why.append("no END record")
            if dup: why.append("duplicate chunk index")
            if not e["oversize"] and set(ch) != set(range(n)): why.append("missing/unexpected chunk index")
            rerr = 0; rcs = set()
            for i, (crc, clen, data) in ch.items():
                exp = min(CHUNK, e["arg_len"] - i * CHUNK) if i < n else -1
                if clen != exp or len(data) != clen: why.append("chunk length mismatch")
                if crc != 0: rerr += 1; rcs.add(crc)
            if rerr and "DM6" not in mut: why.append(f"read error in {rerr} chunk(s)")
            if end is not None:
                if end["emitted"] != len(ch) + dup: why.append("END count mismatch")
                if end["read_errors"] != rerr and "DM6" not in mut: why.append("END read-error count mismatch")
                if end["drops"]: why.append("chunk records lost")
            idxs = sorted(ch)
            if "DM4" in mut and len(idxs) > 1: idxs = idxs[:-1]          # MUTATION: last chunk not appended
            data = b"".join(ch[i][2] for i in idxs)
            argv = data.split(b"\0")
            if argv and argv[-1] == b"": argv = argv[:-1]
            e["argc"] = len(argv); e["block_len"] = len(data)
            if not why and len(data) != e["arg_len"]: why.append("reassembled length != arg_len")
            if not why and e["argc"] != e["bprm_argc"]: why.append("argc != bprm->argc")
            if "DM5" in mut: why = [w for w in why if w.startswith("read error")]   # MUTATION: completeness not checked
            e["complete"] = not why; e["why"] = sorted(set(why)); e["read_rcs"] = sorted(rcs)
            e["in_scope"] = e["cgid"] == sid
            e["sentinel"] = e["complete"] and len(argv) == 2 and argv[0] == b"/bin/true" and argv[1] in (start_tag, end_tag)
            if e["sentinel"] and e["in_scope"]:
                start_seen |= argv[1] == start_tag; end_seen |= argv[1] == end_tag
            e["harness"] = e["old_tid"] in harness_tids and e["in_scope"]
            if e["complete"] or "DM5" in mut:
                e["marker_positions"], e["fragments"] = matcher.scan(argv[:16] if "DM3" in mut else argv)
            else:
                e["marker_positions"], e["fragments"] = None, None
            e["_argv"] = argv
            events.append(e)
            del data, ch
        c = counters or {}
        rx = {"records_exec": n_exec, "records_chunk": n_chunk, "records_end": n_end, "records_fail": n_fail, "records_anom": n_anom, "records_progstat": n_prog,
              "orphan_records": orphans, "malformed_records": malformed}
        ins = [e for e in events if e["in_scope"]]
        outs = [e for e in events if not e["in_scope"]]
        explained, unexplained = [], []
        for e in outs:
            if not e["matched"]:
                (explained if self.t_ready_ns and e["ts"] < self.t_ready_ns else unexplained).append(
                    {"what": "unmatched exec", "comm": e["comm"], "pid": e["pid"], "explanation": "exec syscall entered before the detector was attached" if self.t_ready_ns and e["ts"] < self.t_ready_ns else None})
        for a in anoms:
            if a["cgid"] != sid:
                ok = a["kind"] == "exit_fail_nopend" and self.t_ready_ns and a["ts"] < self.t_ready_ns + 1_000_000_000
                (explained if ok else unexplained).append({"what": a["kind"], "tid": a["tid"], "explanation": "failed exec whose syscall entry preceded attach (returned within 1 s of attach)" if ok else None})
        stats = {
            "events_observed": len(events), "events_complete": sum(e["complete"] for e in events), "events_incomplete": sum(not e["complete"] for e in events),
            "args_inspected": sum(e["argc"] for e in events if e["complete"]), "scope_events": len(ins), "scope_incomplete": sum(not e["complete"] for e in ins),
            "scope_unmatched": sum(not e["matched"] for e in ins), "scope_failed_attempts": sum(f["cgid"] == sid for f in fails),
            "scope_anomalies": sum(a["cgid"] == sid for a in anoms), "scope_entry_read_errors": sum(e["matched"] and (e["fname_rc"] < 0 or e["enter_argc_rc"] < 0 or e["enter_argc_trunc"]) for e in ins),
            "out_of_scope_events": len(outs), "out_of_scope_incomplete": sum(not e["complete"] for e in outs),
            "out_of_scope_explained": len(explained), "out_of_scope_unexplained": len(unexplained),
            "start_sentinel_seen": start_seen, "end_sentinel_seen": end_seen}
        reasons = []
        errtxt = [l for l in self._err if not (l.startswith("READY ") or l.startswith("STOPPED "))]
        if not self.ready: reasons.append(R_NOT_READY)
        if rc not in (0,): reasons.append(R_EXIT)
        if errtxt: reasons.append(R_ERRTXT)
        if counters is None: reasons.append(R_NO_CTR)
        if malformed or orphans: reasons.append(R_MALFORMED)
        if c.get("rb_drop", 0): reasons.append(R_LOSS)
        if c.get("read_err_argv", 0) and "DM6" not in mut: reasons.append(R_READ)
        if counters is not None and not c.get("rb_drop", 0):
            consist = (c["exec"] == n_exec and c["chunks"] == n_chunk and c["ends"] == n_end and c["failed"] == n_fail
                       and c["overwrite"] + c["exit0_pending"] + c["stale"] + c["map_full"] + c["exit_fail_nopend"] == n_anom
                       and c["loader_records"] == n_exec + n_chunk + n_end + n_fail + n_anom + n_prog)
            if not consist and "DM5" not in mut: reasons.append(R_CONSIST)
        if not start_seen: reasons.append(R_START)
        if not end_seen: reasons.append(R_END)
        if stats["scope_incomplete"]: reasons.append(R_INCOMPLETE)
        if stats["out_of_scope_incomplete"]: reasons.append(R_INCOMPLETE_OUT)
        if stats["scope_unmatched"]: reasons.append(R_UNMATCHED)
        if stats["scope_anomalies"]: reasons.append(R_ANOM)
        if stats["scope_entry_read_errors"]: reasons.append(R_ENTRY_READ)
        if unexplained: reasons.append(R_OUT)
        if c.get("map_full", 0): reasons.append(R_MAPFULL)
        if not events: reasons.append(R_NOEV)
        if any(p["recursion_misses"] for p in pstats): reasons.append(R_MISSES)
        kvr = dict(x.split("=", 1) for x in self.ready_line.split()[1:] if "=" in x)
        if self.ready and "progs" in kvr and len(pstats) != int(kvr["progs"]): reasons.append(R_PSTATS)
        return {"complete": not reasons, "fail_reasons": reasons, "counters": counters, "records": rx, "stats": stats,
                "events": events, "failed_attempts": fails, "anomalies": anoms, "out_of_scope_explained": explained,
                "out_of_scope_unexplained": unexplained, "loader_rc": rc, "loader_stderr": errtxt[-60:], "ready_line": self.ready_line,
                "notes": self.notes, "scope_cgroup": sid, "entry": self.entry, "prog_stats": pstats, "fault": self.fault, "fault_idx": self.fault_idx, "rb_bytes": self.rb_bytes,
                "stall_ms": self.stall_ms, "obj": os.path.basename(self.obj), "mut": sorted(mut)}

def forget(result):
    """drop every in-memory argv copy"""
    for e in result.get("events", []): e.pop("_argv", None)

def public(result):
    """result without argv bytes (for JSON)"""
    r = {k: v for k, v in result.items() if not k.startswith("_")}; r["events"] = [{k: v for k, v in e.items() if not k.startswith("_")} for e in result.get("events", [])]
    return r
