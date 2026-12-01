/* MJC Phase 5.29.9 - exec argv detector (libbpf / CO-RE). Shared record layout between the BPF program, the loader and argvexec.py.
 * Every struct is laid out without implicit padding; the loader prints sizeof() of each record in its READY line and the Python parser
 * refuses to run if they differ from its own formats. */
#ifndef ARGVEXEC_H
#define ARGVEXEC_H

#define CHUNK 4096                 /* bytes per argv chunk record */
#define MAX_CHUNKS 512             /* 512 * 4096 = 2 MiB argv block limit (default ARG_MAX with an 8 MiB stack rlimit); larger = oversize -> FAIL */
#define MAX_ENTER_ARGS (1 << 18)   /* argv pointer scan limit at syscall entry; reaching it sets argc_trunc */
#define PATHLEN 256

enum rec_type { R_EXEC = 1, R_CHUNK = 2, R_END = 3, R_FAIL = 4, R_ANOM = 5, R_COUNTERS = 6, R_PROGSTAT = 7 };
enum sc_type { SC_EXECVE = 0, SC_EXECVEAT = 1, SC_NONE = 9 };
enum anom_kind { A_OVERWRITE = 1, A_EXIT0_PENDING = 2, A_STALE_AT_EXIT = 3, A_MAP_FULL = 4, A_EXIT_FAIL_NOPEND = 5 };
/* test-only fault injection, selected by the loader (--fault) for ONE cgroup (--fault-cgid); default F_NONE */
enum fault_mode { F_NONE = 0, F_READ = 1, F_DROP = 2, F_MUTE = 3, F_NOPEND = 4, F_DUPIDX = 5 };
enum ctr_idx { C_ENTER, C_EXEC, C_UNMATCHED, C_FAILED, C_RB_DROP, C_READ_ERR_ARGV, C_READ_ERR_ENTER, C_OVERSIZE, C_OVERWRITE, C_STALE,
               C_EXIT0_PENDING, C_MAP_FULL, C_CHUNKS, C_FAULTS, C_EXIT_FAIL_NOPEND, C_ENDS, NCTR };

struct pend {                      /* stored per TID at sys_enter_execve[at], consumed at sched_process_exec or sys_exit (failure) */
	__u64 seq;
	__u64 ts;
	__u64 cgid;
	__u32 sc;
	__s32 dirfd;
	__s32 flags;
	__u32 enter_argc;
	__s32 argc_rc;
	__u32 argc_trunc;
	__s32 fname_rc;
	__u32 _pad;
	char fname[PATHLEN];
};

struct rec_exec {
	__u32 type, sc;
	__u64 seq, enter_seq, ts, cgid;
	__u32 old_tid, pid, tgid, matched;
	__s32 dirfd, flags;
	__u32 enter_argc;
	__s32 argc_rc;
	__u32 argc_trunc;
	__s32 fname_rc;
	__s32 bprm_argc, bfname_rc, interp_rc;
	__u32 nchunks, oversize, _pad;
	__u64 arg_start, arg_len;
	char comm[16];
	char fname[PATHLEN];           /* filename argument at syscall entry (user string) */
	char bfname[PATHLEN];          /* bprm->filename (kernel) */
	char interp[PATHLEN];          /* bprm->interp (kernel): differs from bfname when binfmt_script ran */
};

struct rec_chunk {
	__u32 type, idx;
	__u64 seq;                     /* seq of the owning R_EXEC */
	__u32 tid;
	__s32 rc;                      /* bpf_probe_read_user() result: 0 or -errno */
	__u32 len;
	__u32 _pad;
	__u8 data[CHUNK];
};

struct rec_end {
	__u32 type, emitted;
	__u64 seq;
	__u32 tid, read_errors, drops, _pad;
};

struct rec_fail {                  /* failed exec attempt (sys_exit with ret < 0 while the entry was pending) */
	__u32 type, sc;
	__u64 seq, enter_seq, cgid;
	__u32 tid;
	__s32 ret;
	__u32 enter_argc;
	__s32 argc_rc;
	__s32 dirfd, flags, fname_rc;
	__u32 argc_trunc;
	char fname[PATHLEN];
};

struct rec_anom {
	__u32 type, kind;
	__u64 seq, cgid, ts;
	__u32 tid, sc;
	__s64 aux;
};

struct rec_progstat {              /* per BPF program, from bpf_prog_info with BPF_ENABLE_STATS held by the loader */
	__u32 type, idx;
	char name[48];
	__u64 run_cnt, run_time_ns, recursion_misses;
};

struct cfg {
	__u32 fault, fault_idx;
	__u64 fault_cgid;
};

#endif
