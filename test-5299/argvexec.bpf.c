// SPDX-License-Identifier: GPL-2.0
/* MJC Phase 5.29.9 - exec argv detector, BPF side (libbpf CO-RE, no vmlinux.h: only the fields used are declared, relocated by BTF).
 *
 *  syscall entry of execve / execveat        : store {seq, syscall type, dirfd, flags, filename, argc at entry, read results} in
 *                                              map `pending` keyed by the calling TID (overwrite of a live entry = anomaly).
 *                                              Three interchangeable entry/exit mechanisms; the loader enables exactly one (--entry):
 *                                              tp (tracepoint/syscalls/sys_{enter,exit}_execve[at]), rawtp (raw_tracepoint/sys_{enter,exit}),
 *                                              fentry (fentry/fexit __x64_sys_execve[at]).
 *  tp_btf/sched_process_exec(p, old_pid, bprm): look the entry up by old_pid (the TID that called exec - independent of the CPU and
 *                                              of ring-buffer ordering), emit R_EXEC + every argv chunk of mm->arg_start..arg_end
 *                                              (rc of EVERY bpf_probe_read_user recorded) + R_END; delete the entry
 *  syscall exit of execve / execveat         : entry still pending -> exec failed (R_FAIL with ret) or, if ret == 0, anomaly; delete
 *  tp_btf/sched_process_exit                : entry still pending at task exit -> anomaly (stale), delete (no TID reuse mixing)
 *  every ring-buffer reserve failure increments C_RB_DROP (loss is counted, never silent).
 *
 * Compile-time mutations (detector mutation tests only): MUT_ONE_CHUNK, MUT_NO_EXECVEAT, MUT_NO_LINK, MUT_VERIFIER_REJECT. */
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "argvexec.h"

char LICENSE[] SEC("license") = "GPL";

struct mm_struct { unsigned long arg_start; unsigned long arg_end; } __attribute__((preserve_access_index));
struct task_struct { struct mm_struct *mm; int pid; int tgid; } __attribute__((preserve_access_index));
struct linux_binprm { int argc; const char *filename; const char *interp; } __attribute__((preserve_access_index));
struct pt_regs { unsigned long r8, r10, dx, si, di, orig_ax; } __attribute__((preserve_access_index));

/* syscall trace event layout (verified against .../events/syscalls/sys_{enter,exit}_execve/format in the preflight step) */
struct sys_enter_ctx { __u64 common; __s64 nr; __u64 args[6]; };
struct sys_exit_ctx { __u64 common; __s64 nr; __s64 ret; };

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 26); } rb SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536); __type(key, __u32); __type(value, struct pend); } pending SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, NCTR); __type(key, __u32); __type(value, __u64); } ctrs SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct cfg); } cfgm SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } seqm SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct pend); } scratch SEC(".maps");

static __always_inline void inc(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&ctrs, &i);
	if (v)
		(*v)++;
}

static __always_inline __u64 next_seq(void)
{
	__u32 z = 0;
	__u64 *s = bpf_map_lookup_elem(&seqm, &z);
	if (!s)
		return 0;
	return __sync_fetch_and_add(s, 1) + 1;
}

static __always_inline struct cfg *getcfg(void)
{
	__u32 z = 0;
	return bpf_map_lookup_elem(&cfgm, &z);
}

static __always_inline void emit_anom(__u32 kind, __u32 tid, __u64 cg, __u32 sc, __s64 aux)
{
	struct rec_anom *a = bpf_ringbuf_reserve(&rb, sizeof(*a), 0);
	if (!a) {
		inc(C_RB_DROP);
		return;
	}
	a->type = R_ANOM;
	a->kind = kind;
	a->seq = next_seq();
	a->cgid = cg;
	a->ts = bpf_ktime_get_ns();
	a->tid = tid;
	a->sc = sc;
	a->aux = aux;
	bpf_ringbuf_submit(a, 0);
}

struct cnt_ctx { __u64 argv; __u32 argc; __s32 rc; __u32 done; __u32 _pad; };

static long cnt_cb(__u64 i, void *vc)
{
	struct cnt_ctx *c = vc;
	__u64 p = 0;
	long rc = bpf_probe_read_user(&p, sizeof(p), (const void *)(c->argv + i * 8));
	if (rc < 0) {
		c->rc = rc;
		return 1;
	}
	if (!p) {
		c->argc = i;
		c->done = 1;
		return 1;
	}
	return 0;
}

static __always_inline int on_enter(__u32 sc, __s32 dirfd, __u64 fname, __u64 argv, __s32 flags)
{
	struct cfg *c = getcfg();
	if (c && c->fault == F_MUTE)
		return 0;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 cg = bpf_get_current_cgroup_id();
	inc(C_ENTER);
	if (c && c->fault == F_NOPEND && c->fault_cgid == cg) {
		inc(C_FAULTS);
		return 0;
	}
	__u32 z = 0;
	struct pend *p = bpf_map_lookup_elem(&scratch, &z);
	if (!p)
		return 0;
	p->seq = next_seq();
	p->ts = bpf_ktime_get_ns();
	p->cgid = cg;
	p->sc = sc;
	p->dirfd = dirfd;
	p->flags = flags;
	p->fname_rc = bpf_probe_read_user_str(p->fname, sizeof(p->fname), (const void *)fname);
	if (p->fname_rc < 0)
		inc(C_READ_ERR_ENTER);
	struct cnt_ctx cc = { .argv = argv };
	if (!argv)
		cc.done = 1;
	else
		bpf_loop(MAX_ENTER_ARGS, cnt_cb, &cc, 0);
	p->enter_argc = cc.argc;
	p->argc_rc = cc.rc;
	p->argc_trunc = (!cc.done && !cc.rc) ? 1 : 0;
	if (cc.rc < 0)
		inc(C_READ_ERR_ENTER);
	struct pend *old = bpf_map_lookup_elem(&pending, &tid);
	if (old) {
		inc(C_OVERWRITE);
		emit_anom(A_OVERWRITE, tid, cg, old->sc, (__s64)old->seq);
	}
	if (bpf_map_update_elem(&pending, &tid, p, BPF_ANY)) {
		inc(C_MAP_FULL);
		emit_anom(A_MAP_FULL, tid, cg, sc, 0);
	}
	return 0;
}

static __always_inline int on_exit(__u32 sc, __s64 ret)
{
	struct cfg *c = getcfg();
	if (c && c->fault == F_MUTE)
		return 0;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 cg = bpf_get_current_cgroup_id();
	struct pend *p = bpf_map_lookup_elem(&pending, &tid);
	if (!p) {
		if (ret < 0) {            /* failed exec whose entry was never recorded (started before attach, or F_NOPEND) */
			inc(C_EXIT_FAIL_NOPEND);
			emit_anom(A_EXIT_FAIL_NOPEND, tid, cg, sc, ret);
		}
		return 0;
	}
	if (ret == 0) {               /* successful exec but sched_process_exec did not consume the entry */
		inc(C_EXIT0_PENDING);
		emit_anom(A_EXIT0_PENDING, tid, cg, p->sc, (__s64)p->seq);
	} else {
		inc(C_FAILED);
		struct rec_fail *f = bpf_ringbuf_reserve(&rb, sizeof(*f), 0);
		if (!f) {
			inc(C_RB_DROP);
		} else {
			f->type = R_FAIL;
			f->sc = p->sc;
			f->seq = next_seq();
			f->enter_seq = p->seq;
			f->cgid = p->cgid;
			f->tid = tid;
			f->ret = (__s32)ret;
			f->enter_argc = p->enter_argc;
			f->argc_rc = p->argc_rc;
			f->argc_trunc = p->argc_trunc;
			f->dirfd = p->dirfd;
			f->flags = p->flags;
			f->fname_rc = p->fname_rc;
			bpf_probe_read_kernel(f->fname, sizeof(f->fname), p->fname);
			bpf_ringbuf_submit(f, 0);
		}
	}
	bpf_map_delete_elem(&pending, &tid);
	return 0;
}

/* ---- syscall entry/exit, mechanism 1: syscall trace events (tracepoint/syscalls/...) ---- */
SEC("tracepoint/syscalls/sys_enter_execve")
int tp_enter_execve(struct sys_enter_ctx *ctx)
{
	return on_enter(SC_EXECVE, -100, ctx->args[0], ctx->args[1], 0);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int tp_enter_execveat(struct sys_enter_ctx *ctx)
{
#ifdef MUT_NO_EXECVEAT
	return 0;
#else
	return on_enter(SC_EXECVEAT, (__s32)ctx->args[0], ctx->args[1], ctx->args[2], (__s32)ctx->args[4]);
#endif
}

SEC("tracepoint/syscalls/sys_exit_execve")
int tp_exit_execve(struct sys_exit_ctx *ctx)
{
	return on_exit(SC_EXECVE, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_execveat")
int tp_exit_execveat(struct sys_exit_ctx *ctx)
{
	return on_exit(SC_EXECVEAT, ctx->ret);
}

/* ---- mechanism 2: raw tracepoints sys_enter / sys_exit (x86_64 syscall numbers 59 execve, 322 execveat) ---- */
#define NR_EXECVE 59
#define NR_EXECVEAT 322
SEC("raw_tracepoint/sys_enter")
int raw_enter(struct bpf_raw_tracepoint_args *ctx)
{
	long id = (long)ctx->args[1];
	if (id != NR_EXECVE && id != NR_EXECVEAT)
		return 0;
	struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
	if (id == NR_EXECVE)
		return on_enter(SC_EXECVE, -100, BPF_CORE_READ(regs, di), BPF_CORE_READ(regs, si), 0);
#ifdef MUT_NO_EXECVEAT
	return 0;
#else
	return on_enter(SC_EXECVEAT, (__s32)BPF_CORE_READ(regs, di), BPF_CORE_READ(regs, si), BPF_CORE_READ(regs, dx), (__s32)BPF_CORE_READ(regs, r8));
#endif
}

SEC("raw_tracepoint/sys_exit")
int raw_exit(struct bpf_raw_tracepoint_args *ctx)
{
	struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
	long id = (long)BPF_CORE_READ(regs, orig_ax);
	if (id != NR_EXECVE && id != NR_EXECVEAT)
		return 0;
	return on_exit(id == NR_EXECVE ? SC_EXECVE : SC_EXECVEAT, (__s64)ctx->args[1]);
}

/* ---- mechanism 3: fentry / fexit on the x86_64 syscall entry functions (BPF trampoline, no trace event involved) ---- */
SEC("fentry/__x64_sys_execve")
int BPF_PROG(fe_execve, const struct pt_regs *regs)
{
	return on_enter(SC_EXECVE, -100, BPF_CORE_READ(regs, di), BPF_CORE_READ(regs, si), 0);
}

SEC("fentry/__x64_sys_execveat")
int BPF_PROG(fe_execveat, const struct pt_regs *regs)
{
#ifdef MUT_NO_EXECVEAT
	return 0;
#else
	return on_enter(SC_EXECVEAT, (__s32)BPF_CORE_READ(regs, di), BPF_CORE_READ(regs, si), BPF_CORE_READ(regs, dx), (__s32)BPF_CORE_READ(regs, r8));
#endif
}

SEC("fexit/__x64_sys_execve")
int BPF_PROG(fx_execve, const struct pt_regs *regs, long ret)
{
	return on_exit(SC_EXECVE, ret);
}

SEC("fexit/__x64_sys_execveat")
int BPF_PROG(fx_execveat, const struct pt_regs *regs, long ret)
{
	return on_exit(SC_EXECVEAT, ret);
}

struct chunk_ctx { __u64 start, len, seq; __u32 tid, errors, drops, emitted, fault, fidx; };

static long chunk_cb(__u64 i, void *vc)
{
	struct chunk_ctx *c = vc;
	__u64 off = i * CHUNK;
	if (off >= c->len)
		return 1;
	__u64 sz = c->len - off;
	if (sz > CHUNK)
		sz = CHUNK;
	if (c->fault == F_DROP && i == c->fidx) {   /* test fault: this chunk is deliberately never emitted */
		inc(C_FAULTS);
		return 0;
	}
	struct rec_chunk *r = bpf_ringbuf_reserve(&rb, sizeof(*r), 0);
	if (!r) {
		inc(C_RB_DROP);
		c->drops++;
		return 0;
	}
	__u64 src = c->start + off;
	if (c->fault == F_READ && i == c->fidx) {   /* test fault: a real failing read (unmapped user address) */
		src = 1;
		inc(C_FAULTS);
	}
	r->type = R_CHUNK;
	r->idx = (__u32)i;
	if (c->fault == F_DUPIDX && i == c->fidx) { /* test fault: corrupted chunk index (duplicate) */
		r->idx = i ? (__u32)(i - 1) : 1;
		inc(C_FAULTS);
	}
	r->seq = c->seq;
	r->tid = c->tid;
	r->len = (__u32)sz;
	r->_pad = 0;
#ifdef MUT_VERIFIER_REJECT
	long rc = bpf_probe_read_user(r->data, sz + 64, (const void *)src);
#else
	long rc = bpf_probe_read_user(r->data, sz, (const void *)src);
#endif
	r->rc = (__s32)rc;
	if (rc < 0) {
		inc(C_READ_ERR_ARGV);
		c->errors++;
	}
	inc(C_CHUNKS);
	c->emitted++;
	bpf_ringbuf_submit(r, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct cfg *c = getcfg();
	if (c && c->fault == F_MUTE)
		return 0;
	inc(C_EXEC);
	__u32 key = (__u32)old_pid;
	__u64 cg = bpf_get_current_cgroup_id();
	struct rec_exec *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		inc(C_RB_DROP);
		bpf_map_delete_elem(&pending, &key);
		return 0;
	}
	e->type = R_EXEC;
	e->seq = next_seq();
	e->ts = bpf_ktime_get_ns();
	e->cgid = cg;
	e->old_tid = key;
	e->pid = BPF_CORE_READ(p, pid);
	e->tgid = BPF_CORE_READ(p, tgid);
#ifdef MUT_NO_LINK
	struct pend *pd = 0;
#else
	struct pend *pd = bpf_map_lookup_elem(&pending, &key);
#endif
	if (pd) {
		e->matched = 1;
		e->sc = pd->sc;
		e->enter_seq = pd->seq;
		e->dirfd = pd->dirfd;
		e->flags = pd->flags;
		e->enter_argc = pd->enter_argc;
		e->argc_rc = pd->argc_rc;
		e->argc_trunc = pd->argc_trunc;
		e->fname_rc = pd->fname_rc;
		bpf_probe_read_kernel(e->fname, sizeof(e->fname), pd->fname);
		bpf_map_delete_elem(&pending, &key);
	} else {
		inc(C_UNMATCHED);
		e->matched = 0;
		e->sc = SC_NONE;
		e->enter_seq = 0;
		e->dirfd = 0;
		e->flags = 0;
		e->enter_argc = 0;
		e->argc_rc = 0;
		e->argc_trunc = 0;
		e->fname_rc = 0;
		e->fname[0] = 0;
	}
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->bprm_argc = BPF_CORE_READ(bprm, argc);
	e->bfname_rc = bpf_probe_read_kernel_str(e->bfname, sizeof(e->bfname), BPF_CORE_READ(bprm, filename));
	e->interp_rc = bpf_probe_read_kernel_str(e->interp, sizeof(e->interp), BPF_CORE_READ(bprm, interp));
	struct mm_struct *mm = BPF_CORE_READ(p, mm);
	__u64 s = BPF_CORE_READ(mm, arg_start), en = BPF_CORE_READ(mm, arg_end);
	__u64 len = en > s ? en - s : 0;
	__u32 n = (__u32)((len + CHUNK - 1) / CHUNK);
	e->arg_start = s;
	e->arg_len = len;
	e->nchunks = n;
	e->oversize = n > MAX_CHUNKS;
	e->_pad = 0;
	if (e->oversize)
		inc(C_OVERSIZE);
	__u64 seq = e->seq;
	bpf_ringbuf_submit(e, 0);

	struct chunk_ctx cc = { .start = s, .len = len, .seq = seq, .tid = key };
	if (c && c->fault_cgid == cg) {
		cc.fault = c->fault;
		cc.fidx = c->fault_idx;
	}
	__u32 loops = n > MAX_CHUNKS ? MAX_CHUNKS : n;
#ifdef MUT_ONE_CHUNK
	if (loops > 1)
		loops = 1;
#endif
	bpf_loop(loops, chunk_cb, &cc, 0);

	struct rec_end *z = bpf_ringbuf_reserve(&rb, sizeof(*z), 0);
	if (!z) {
		inc(C_RB_DROP);
		return 0;
	}
	z->type = R_END;
	z->emitted = cc.emitted;
	z->seq = seq;
	z->tid = key;
	z->read_errors = cc.errors;
	z->drops = cc.drops;
	z->_pad = 0;
	inc(C_ENDS);
	bpf_ringbuf_submit(z, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_task_exit, struct task_struct *p)
{
	struct cfg *c = getcfg();
	if (c && c->fault == F_MUTE)
		return 0;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct pend *pd = bpf_map_lookup_elem(&pending, &tid);
	if (pd) {
		inc(C_STALE);
		emit_anom(A_STALE_AT_EXIT, tid, pd->cgid, pd->sc, (__s64)pd->seq);
		bpf_map_delete_elem(&pending, &tid);
	}
	return 0;
}
