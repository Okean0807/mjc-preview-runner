#!/usr/bin/env python3
"""Privileged /proc observer (test only). Samples EVERY process of the host pid namespace (so also the processes inside the sandbox's child pid
namespace) as fast as it can, until a stop file appears:
  * /proc/PID/cmdline  -> does any dummy secret value occur in argv?           (the finding of the review)
  * /proc/PID/environ  -> which processes hold a secret in their environment?
  * /proc/PID/fd       -> which processes hold the secret carrier pipe (by inode)?
Dummy secret values come from the environment of THIS process (names in OBS_NAMES), the carrier inode from OBS_CARRIER_INODE.
Output (JSON): counts and process identities (argv0 basename + script basename), never a secret value."""
import json, os, sys, time
names = [n for n in os.environ.get("OBS_NAMES", "").split(",") if n]
vals = {n: os.environ[n].encode() for n in names}
ino = os.environ.get("OBS_CARRIER_INODE", "")
stop, out = sys.argv[1], sys.argv[2]
me = str(os.getpid())
for n in names: os.environ.pop(n, None)          # hygiene: do not keep them in our own environ after reading
def ident(pid):
    try:
        parts = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
    except Exception: return None
    a0 = os.path.basename(parts[0].decode("latin1")) if parts and parts[0] else "?"
    script = ""
    for p in parts[1:4]:
        s = p.decode("latin1")
        if s.endswith((".mjs", ".mts", ".py", ".sh")): script = os.path.basename(s); break
    return f"{a0}:{script}" if script else a0
cmd_hits, env_holders, carrier_holders, seen, sweeps = {}, {}, {}, {}, 0
while not os.path.exists(stop):
    sweeps += 1
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or pid == me: continue
        try: cmd = open(f"/proc/{pid}/cmdline", "rb").read()
        except Exception: continue
        k0 = ident(pid)
        if k0: seen[k0] = seen.get(k0, 0) + 1
        hit = [n for n, v in vals.items() if v in cmd]
        if hit:
            k = f"{ident(pid)} [{','.join(hit)}]"; cmd_hits[k] = cmd_hits.get(k, 0) + 1
        try: env = open(f"/proc/{pid}/environ", "rb").read()
        except Exception: env = b""
        if any(v in env for v in vals.values()):
            k = ident(pid) or "?"; env_holders[k] = env_holders.get(k, 0) + 1
        if ino:
            try:
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    try:
                        if os.readlink(f"/proc/{pid}/fd/{fd}") == f"pipe:[{ino}]":
                            k = ident(pid) or "?"; carrier_holders[k] = carrier_holders.get(k, 0) + 1; break
                    except Exception: pass
            except Exception: pass
json.dump({"sweeps": sweeps, "seen": seen, "argv_hits": cmd_hits, "environ_holders": env_holders, "carrier_holders": carrier_holders}, open(out, "w"))
