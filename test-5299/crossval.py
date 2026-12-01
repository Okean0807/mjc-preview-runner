#!/usr/bin/env python3
"""MJC Phase 5.29.9 - eBPF vs strace cross-validation with an explicit three-layer argv model.

  L1  argv passed to execve/execveat           : strace (argv) and, independently, eBPF at syscall entry (argc only)
  L2  argv after binfmt_script (model)         : computed from L1 + the script headers, following fs/binfmt_script.c:
                                                 argv = [i_name] (+ [i_arg]) + [bprm->interp so far] + L1[1:], repeated per script level
  L3  argv observed at sched_process_exec      : eBPF (mm->arg_start..arg_end, every read checked), plus the kernel's bprm->argc
The executable model follows fs/exec.c alloc_bprm(): bprm->filename = path (execve, absolute path or AT_FDCWD) or
"/dev/fd/<dirfd>[/<path>]" (execveat relative / AT_EMPTY_PATH).
Every exec is paired by TID and per-TID order (never by arrival order across CPUs). A pair agrees only if EVERY field agrees;
nothing is tolerated silently: each disagreement is listed. Output contains no argv values."""
import os

AT_FDCWD, AT_EMPTY_PATH = -100, 0x1000
BINPRM_BUF_SIZE = 256

def bprm_filename(sc, path, dirfd, flags):
    if sc == "execve" or dirfd == AT_FDCWD or path.startswith(b"/"): return path
    if path == b"": return b"/dev/fd/%d" % dirfd
    return b"/dev/fd/%d/%s" % (dirfd, path)

def read_shebang(fpath):
    """None (not a script) | (i_name, i_arg or None) | 'unreadable' ; parsing as fs/binfmt_script.c load_script()"""
    try:
        with open(fpath, "rb") as f: buf = f.read(BINPRM_BUF_SIZE)
    except OSError:
        return "unreadable"
    if buf[:2] != b"#!": return None
    nl = buf.find(b"\n"); line = buf[2:nl if nl >= 0 else len(buf)]
    line = line.split(b"\0", 1)[0].rstrip(b" \t")
    line = line.lstrip(b" \t")
    if not line: return "unreadable"
    j = 0
    while j < len(line) and line[j:j + 1] not in (b" ", b"\t"): j += 1
    i_name, rest = line[:j], line[j:].lstrip(b" \t")
    return i_name, (rest or None)

def model_l2(st, cwd_hint=None):
    """returns (argv_L2 or None, final_interp, script_levels, error)"""
    path, dirfd, dpath = st["path"], st["dirfd"], st.get("dirfd_path")
    if path.startswith(b"/"): fpath = path
    elif dirfd not in (AT_FDCWD, None) and dpath is not None: fpath = dpath if path == b"" else dpath + b"/" + path
    elif cwd_hint is not None: fpath = os.path.join(cwd_hint.encode(), path)
    else: return None, None, [], "relative path without a known directory"
    argv = list(st["argv"] or [])
    if not argv: argv = [b""]                                  # kernel >= 5.18 inserts "" when argc == 0
    interp = bprm_filename(st["syscall"], path, dirfd if dirfd is not None else AT_FDCWD, st["flags"])
    levels, cur = [], fpath
    for _ in range(5):                                         # BINPRM_MAX_RECURSION 4
        sb = read_shebang(cur)
        if sb == "unreadable": return None, None, levels, "script header unreadable"
        if sb is None: break
        i_name, i_arg = sb
        argv = [i_name] + ([i_arg] if i_arg else []) + [interp] + argv[1:]
        levels.append({"interpreter": i_name.decode("latin1"), "has_arg": i_arg is not None})
        interp = i_name; cur = i_name if i_name.startswith(b"/") else (os.path.join(cwd_hint.encode(), i_name) if cwd_hint else i_name)
    return argv, interp, levels, None

def _blen(argv): return sum(len(a) + 1 for a in argv)

def compare_pair(e, st, matcher, cwd_hint=None):
    """e: eBPF exec event (with _argv); st: strace event (ret 0). -> record without values"""
    l1 = st["argv"] or []
    l2, final_interp, levels, merr = model_l2(st, cwd_hint)
    l3 = e.get("_argv") if e["complete"] else None
    exp_bf = bprm_filename(st["syscall"], st["path"], st["dirfd"] if st["dirfd"] is not None else AT_FDCWD, st["flags"])
    p1, f1 = matcher.scan(l1)
    p2, f2 = matcher.scan(l2) if l2 is not None else (None, None)
    chk = {
        "strace_argv_parsed": bool(st["argv_ok"]),
        "ebpf_block_complete": bool(e["complete"]),
        "ebpf_linked_to_entry": bool(e["matched"]),
        "syscall": e["syscall"] == st["syscall"],
        "entry_filename": e["entry_fname"].encode("latin1") == st["path"],
        "entry_dirfd_flags": st["syscall"] == "execve" or (e["dirfd"] == st["dirfd"] and e["flags"] == st["flags"]),
        "bprm_filename_model": e["bprm_filename"].encode("latin1") == exp_bf,
        "argc_L1_entry": e["enter_argc"] == len(l1) and not e["enter_argc_trunc"] and e["enter_argc_rc"] == 0,
        "argv_model_resolved": l2 is not None,
        "interp_model": l2 is not None and e["interp"].encode("latin1") == final_interp,
        "argc_L2_vs_L3": l2 is not None and e["argc"] == len(l2),
        "bprm_argc_vs_L3": e["bprm_argc"] == e["argc"],
        "block_len_L2_vs_L3": l2 is not None and e["arg_len"] == _blen(l2),
        "argv_bytes_L2_eq_L3": l2 is not None and l3 is not None and l2 == l3,
        "markers_L2_vs_L3": p2 is not None and e["marker_positions"] is not None and p2 == e["marker_positions"],
        "no_fragments": (f1 or 0) == 0 and (f2 or 0) == 0 and (e["fragments"] or 0) == 0,
    }
    bad = [k for k, v in chk.items() if not v]
    return {
        "tid": st["tid"], "ebpf_seq": e["seq"], "strace_order": st["order"], "pid_after_exec": e["pid"], "tgid_after_exec": e["tgid"],
        "syscall": {"strace": st["syscall"], "ebpf": e["syscall"]},
        "executable": {"strace_path": st["path"].decode("latin1"), "strace_dirfd": st["dirfd"], "strace_dirfd_path": (st.get("dirfd_path") or b"").decode("latin1") or None,
                       "strace_flags": st["flags"], "ebpf_entry_filename": e["entry_fname"], "ebpf_dirfd": e["dirfd"], "ebpf_flags": e["flags"],
                       "expected_bprm_filename": exp_bf.decode("latin1"), "ebpf_bprm_filename": e["bprm_filename"], "ebpf_interp": e["interp"],
                       "model_interp": final_interp.decode("latin1") if final_interp else None, "comm": e["comm"]},
        "argc": {"L1_strace": len(l1), "L1_ebpf_entry": e["enter_argc"], "L2_model": len(l2) if l2 is not None else None, "L3_ebpf_block": e["argc"], "L3_bprm_argc": e["bprm_argc"]},
        "block_len": {"L2_model": _blen(l2) if l2 is not None else None, "L3_ebpf": e["arg_len"]},
        "script_levels": levels, "model_error": merr,
        "markers": {"L1_strace": p1, "L2_model": p2, "L3_ebpf": e["marker_positions"]},
        "fragments": {"L1_strace": f1, "L2_model": f2, "L3_ebpf": e["fragments"]},
        "ebpf_read": {"complete": e["complete"], "why": e["why"]},
        "checks": chk, "verdict": "agree" if not bad else "DISAGREE", "disagreements": bad}

def compare(res, straced, matcher, launcher_tids=(), cwd_hint=None):
    """res: argvexec result; straced: strace_exec.parse() events. Every in-scope exec except the sentinels and the strace launcher's
    own exec must pair with a strace exec, and every strace exec with an eBPF exec; failed attempts are paired the same way."""
    sid = res["scope_cgroup"]
    E = [e for e in res["events"] if e["in_scope"] and not e["sentinel"] and not (e["old_tid"] in launcher_tids and os.path.basename(e["bprm_filename"]) == "strace")]
    launchers = [e for e in res["events"] if e["in_scope"] and e["old_tid"] in launcher_tids and os.path.basename(e["bprm_filename"]) == "strace"]
    S = [s for s in straced if s.get("ret") == 0]
    by_e, by_s = {}, {}
    for e in sorted(E, key=lambda x: x["seq"]): by_e.setdefault(e["old_tid"], []).append(e)
    for s in S: by_s.setdefault(s["tid"], []).append(s)
    pairs, only_e, only_s = [], [], []
    for tid in sorted(set(by_e) | set(by_s)):
        a, b = by_e.get(tid, []), by_s.get(tid, [])
        for i in range(max(len(a), len(b))):
            if i < len(a) and i < len(b): pairs.append(compare_pair(a[i], b[i], matcher, cwd_hint))
            elif i < len(a): only_e.append({"tid": tid, "ebpf_seq": a[i]["seq"], "comm": a[i]["comm"], "syscall": a[i]["syscall"], "complete": a[i]["complete"], "argc": a[i]["argc"]})
            else: only_s.append({"tid": tid, "strace_order": b[i]["order"], "syscall": b[i]["syscall"], "path": b[i]["path"].decode("latin1"), "argc": len(b[i]["argv"] or [])})
    # failed attempts
    FE = [f for f in res["failed_attempts"] if f["cgid"] == sid]
    FS = [s for s in straced if s.get("ret") not in (0, None)]
    fe, fs = {}, {}
    for f in sorted(FE, key=lambda x: x["seq"]): fe.setdefault(f["tid"], []).append(f)
    for s in FS: fs.setdefault(s["tid"], []).append(s)
    fpairs, fonly_e, fonly_s = [], [], []
    for tid in sorted(set(fe) | set(fs)):
        a, b = fe.get(tid, []), fs.get(tid, [])
        for i in range(max(len(a), len(b))):
            if i < len(a) and i < len(b):
                x, y = a[i], b[i]
                chk = {"syscall": x["syscall"] == y["syscall"], "entry_filename": x["entry_fname"].encode("latin1") == y["path"],
                       "errno": y["ret_errno"] is not None and x["ret"] == y["ret_errno"], "argc_L1": x["enter_argc"] == len(y["argv"] or []) and x["enter_argc_rc"] == 0}
                fpairs.append({"tid": tid, "syscall": y["syscall"], "path": y["path"].decode("latin1"), "errno": y["errno"], "ebpf_ret": x["ret"], "checks": chk,
                               "verdict": "agree" if all(chk.values()) else "DISAGREE", "disagreements": [k for k, v in chk.items() if not v]})
            elif i < len(a): fonly_e.append({"tid": tid, "syscall": a[i]["syscall"], "ret": a[i]["ret"], "path": a[i]["entry_fname"]})
            else: fonly_s.append({"tid": tid, "syscall": b[i]["syscall"], "errno": b[i]["errno"], "path": b[i]["path"].decode("latin1")})
    unfinished = [s for s in straced if s.get("ret") is None]
    dis = [p for p in pairs if p["verdict"] != "agree"] + [p for p in fpairs if p["verdict"] != "agree"]
    equal = not dis and not only_e and not only_s and not fonly_e and not fonly_s and not unfinished
    return {"equal": equal, "pairs": len(pairs), "agree": sum(p["verdict"] == "agree" for p in pairs), "failed_attempt_pairs": len(fpairs),
            "failed_attempts_agree": sum(p["verdict"] == "agree" for p in fpairs), "only_ebpf": only_e, "only_strace": only_s,
            "failed_only_ebpf": fonly_e, "failed_only_strace": fonly_s, "strace_unfinished": len(unfinished),
            "excluded": {"sentinels": sum(e["sentinel"] for e in res["events"] if e["in_scope"]), "strace_launcher_execs": len(launchers),
                         "launcher_blocks_complete": all(e["complete"] for e in launchers), "launcher_marker_hits": sum(bool(e["marker_positions"]) for e in launchers)},
            "disagreements": dis, "pair_records": pairs, "failed_attempt_records": fpairs}
