#!/usr/bin/env python3
"""MJC Phase 5.29.9 - independent strace side of the cross-validation.
strace -f -qq -xx -y -s 1000000 -e trace=execve,execveat -e signal=none  (every string hex-escaped, fd arguments decoded to paths).
parse() returns one event per exec ATTEMPT (successful or failed) in the order strace wrote them:
tid, syscall, path (bytes), dirfd, dirfd_path, flags, argv (bytes list, in memory only), ret, errno. The raw trace is deleted by the caller."""
import errno as _errno, re

AT_FDCWD = -100
FLAGS = {"AT_EMPTY_PATH": 0x1000, "AT_SYMLINK_NOFOLLOW": 0x100}
_HEXSTR = rb'"((?:\\x[0-9a-f]{2})*)"(\.\.\.)?'
_hexre = re.compile(_HEXSTR)

def _hex(s): return bytes.fromhex(s.replace(b"\\x", b"").decode()) if s else b""

class _P:
    def __init__(self, s): self.s, self.i = s, 0
    def ws(self):
        while self.i < len(self.s) and self.s[self.i:self.i + 1] in (b" ", b","): self.i += 1
    def string(self):
        self.ws(); m = _hexre.match(self.s, self.i)
        if not m: raise ValueError("string expected")
        self.i = m.end(); return _hex(m.group(1)), bool(m.group(2))
    def dirfd(self):
        self.ws()
        if self.s.startswith(b"AT_FDCWD", self.i): self.i += 8; return AT_FDCWD, None
        m = re.compile(rb"(-?\d+)(?:<((?:\\x[0-9a-f]{2})*)>)?").match(self.s, self.i)
        if not m: raise ValueError("dirfd expected")
        self.i = m.end(); return int(m.group(1)), (_hex(m.group(2)) if m.group(2) is not None else None)
    def argv(self):
        self.ws()
        if self.s.startswith(b"NULL", self.i): self.i += 4; return None, True
        if self.s[self.i:self.i + 1] != b"[": raise ValueError("array expected")
        self.i += 1; out, ok = [], True
        while True:
            self.ws()
            if self.s[self.i:self.i + 1] == b"]": self.i += 1; break
            if self.s.startswith(b"...", self.i): ok = False; self.i += 3; continue
            v, trunc = self.string(); out.append(v); ok = ok and not trunc
        return out, ok
    def skip_envp(self):
        self.ws()
        if self.s[self.i:self.i + 1] == b"[":
            depth = 0
            while self.i < len(self.s):
                ch = self.s[self.i:self.i + 1]
                if ch == b'"': self.string(); continue
                if ch == b"[": depth += 1
                if ch == b"]":
                    depth -= 1
                    if depth == 0: self.i += 1; return
                self.i += 1
        else:
            m = re.compile(rb"(0x[0-9a-f]+|NULL)(\s*/\*[^*]*\*/)?").match(self.s, self.i)
            if not m: raise ValueError("envp expected")
            self.i = m.end()
    def flags(self):
        self.ws(); m = re.compile(rb"([A-Z_|0-9x]+)").match(self.s, self.i)
        if not m: raise ValueError("flags expected")
        self.i = m.end(); v = 0
        for part in m.group(1).decode().split("|"):
            v |= FLAGS[part] if part in FLAGS else int(part, 0)
        return v

def _args(sc, rest):
    p = _P(rest); ev = {"dirfd": AT_FDCWD, "dirfd_path": None, "flags": 0}
    if sc == "execveat": ev["dirfd"], ev["dirfd_path"] = p.dirfd()
    ev["path"], ptrunc = p.string()
    ev["argv"], ok = p.argv()
    p.skip_envp()
    if sc == "execveat": ev["flags"] = p.flags()
    ev["argv_ok"] = ok and not ptrunc
    return ev

_RES = re.compile(rb"\)\s*=\s*(-?\d+)(?:\s+([A-Z0-9]+))?")

def parse(raw):
    out, pending, order, problems = [], {}, 0, 0
    for line in raw.split(b"\n"):
        m = re.match(rb"^(\d+)\s+(execve|execveat)\((.*)$", line)
        if m:
            tid, sc, rest = int(m.group(1)), m.group(2).decode(), m.group(3)
            try: ev = _args(sc, rest)
            except (ValueError, KeyError): ev = {"path": b"", "argv": None, "argv_ok": False, "dirfd": None, "dirfd_path": None, "flags": 0}; problems += 1
            ev.update({"tid": tid, "syscall": sc, "order": order}); order += 1
            if rest.rstrip().endswith(b"<unfinished ...>"): pending[tid] = ev; continue
            r = _RES.search(rest)
            ev["ret"] = int(r.group(1)) if r else None; ev["errno"] = r.group(2).decode() if r and r.group(2) else None
            out.append(ev); continue
        m = re.match(rb"^(\d+)\s+<\.\.\. (execve|execveat) resumed>(.*)$", line)
        if m and int(m.group(1)) in pending:
            ev = pending.pop(int(m.group(1))); r = _RES.search(m.group(3))
            ev["ret"] = int(r.group(1)) if r else None; ev["errno"] = r.group(2).decode() if r and r.group(2) else None
            out.append(ev)
    for ev in pending.values(): ev["ret"] = None; ev["errno"] = None; out.append(ev)
    for ev in out:
        ev["ret_errno"] = -getattr(_errno, ev["errno"]) if ev.get("errno") and hasattr(_errno, ev["errno"]) else (ev["ret"] if ev["ret"] == 0 else None)
    out.sort(key=lambda e: e["order"])
    return out, problems

def cmd(strace, outfile):
    return [strace, "-f", "-qq", "-xx", "-y", "-s", "1000000", "-e", "trace=execve,execveat", "-e", "signal=none", "-o", outfile, "--"]
