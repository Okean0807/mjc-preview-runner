// SPDX-License-Identifier: GPL-2.0
/* MJC Phase 5.29.9 - exec argv detector, user-space loader (libbpf).
 * usage: argvexec OBJ --entry tp|rawtp|fentry [--rb-bytes N] [--fault none|read|drop|mute|nopend|dupidx --fault-cgid ID --fault-idx K] [--stall-ms MS]
 * --entry selects the ONE syscall entry/exit mechanism that is loaded (the other programs are not loaded at all).
 * BPF_ENABLE_STATS is held for the whole session; per program run_cnt / recursion_misses are reported (R_PROGSTAT) before the counters.
 * Loads OBJ, sets the ring-buffer size and the test-fault config BEFORE attaching, attaches every program, prints one line
 * "READY ..." on stderr, then streams every ring-buffer record to stdout as [u32 length][record] until SIGINT/SIGTERM.
 * On stop: drain, detach, drain again, then append one R_COUNTERS record (per-CPU counters summed) and exit 0.
 * Any failure prints "ERROR: <stage>: <reason>" on stderr and exits non-zero (2 usage, 3 open, 4 load, 5 attach, 6 ringbuf/stats, 7 poll, 8 output).
 * The record stream contains argv bytes: it is written to a pipe only, never to a file, and is never printed. */
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "argvexec.h"

static volatile sig_atomic_t stop_flag;
static int write_err;
static uint64_t nrec;

static void on_sig(int s) { (void)s; stop_flag = 1; }

static int print_fn(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int on_rec(void *ctx, void *data, size_t sz)
{
	(void)ctx;
	uint32_t n = (uint32_t)sz;
	if (fwrite(&n, sizeof(n), 1, stdout) != 1 || fwrite(data, 1, sz, stdout) != sz) {
		write_err = 1;
		return -1;
	}
	nrec++;
	return 0;
}

static int fault_of(const char *s)
{
	static const char *names[] = { "none", "read", "drop", "mute", "nopend", "dupidx" };
	for (int i = 0; i < 6; i++)
		if (!strcmp(s, names[i]))
			return i;
	return -1;
}

static void die(int code, const char *stage, int err)
{
	fprintf(stderr, "ERROR: %s: %s (%d)\n", stage, strerror(err < 0 ? -err : err), err);
	fflush(stderr);
	exit(code);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "ERROR: usage: argvexec OBJ [options]\n");
		return 2;
	}
	const char *obj_path = argv[1];
	unsigned long long rb_bytes = 1ULL << 26, fault_cgid = 0;
	int fault = F_NONE, fault_idx = 0, stall_ms = 0;
	const char *entry = NULL;
	for (int i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--rb-bytes") && i + 1 < argc)
			rb_bytes = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "--fault") && i + 1 < argc) {
			fault = fault_of(argv[++i]);
			if (fault < 0) {
				fprintf(stderr, "ERROR: usage: unknown fault\n");
				return 2;
			}
		} else if (!strcmp(argv[i], "--fault-cgid") && i + 1 < argc)
			fault_cgid = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "--fault-idx") && i + 1 < argc)
			fault_idx = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--entry") && i + 1 < argc)
			entry = argv[++i];
		else if (!strcmp(argv[i], "--stall-ms") && i + 1 < argc)
			stall_ms = atoi(argv[++i]);
		else {
			fprintf(stderr, "ERROR: usage: unknown option %s\n", argv[i]);
			return 2;
		}
	}
	const char *prefix = NULL;
	if (entry && !strcmp(entry, "tp"))
		prefix = "tp_";
	else if (entry && !strcmp(entry, "rawtp"))
		prefix = "raw_";
	else if (entry && !strcmp(entry, "fentry"))
		prefix = "f";
	if (!prefix) {
		fprintf(stderr, "ERROR: usage: --entry tp|rawtp|fentry is required\n");
		return 2;
	}
	libbpf_set_print(print_fn);
	struct sigaction sa = { 0 };
	sa.sa_handler = on_sig;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj)
		die(3, "open", errno);
	struct bpf_map *rbm = bpf_object__find_map_by_name(obj, "rb");
	struct bpf_map *ctrm = bpf_object__find_map_by_name(obj, "ctrs");
	struct bpf_map *cfgm = bpf_object__find_map_by_name(obj, "cfgm");
	if (!rbm || !ctrm || !cfgm)
		die(3, "open (maps missing)", ENOENT);
	struct bpf_program *prog;
	int nload = 0;
	bpf_object__for_each_program(prog, obj) {
		const char *n = bpf_program__name(prog);
		int common = !strcmp(n, "on_exec") || !strcmp(n, "on_task_exit");
		int mine = !strncmp(n, prefix, strlen(prefix)) && (strcmp(prefix, "f") || !strncmp(n, "fe_", 3) || !strncmp(n, "fx_", 3));
		bpf_program__set_autoload(prog, common || mine);
		nload += common || mine;
	}
	int stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
	if (stats_fd < 0)
		die(6, "enable stats", stats_fd);
	int err = bpf_map__set_max_entries(rbm, (__u32)rb_bytes);
	if (err)
		die(3, "set ring buffer size", err);
	err = bpf_object__load(obj);
	if (err)
		die(4, "load", err);
	struct cfg c = { .fault = (__u32)fault, .fault_idx = (__u32)fault_idx, .fault_cgid = fault_cgid };
	__u32 z = 0;
	err = bpf_map_update_elem(bpf_map__fd(cfgm), &z, &c, BPF_ANY);
	if (err)
		die(4, "config", errno);

	struct bpf_link *links[16];
	int nl = 0;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__autoload(prog))
			continue;
		if (nl >= 16)
			die(5, "attach (too many programs)", E2BIG);
		struct bpf_link *l = bpf_program__attach(prog);
		if (!l) {
			int e = errno;
			fprintf(stderr, "ERROR: attach %s\n", bpf_program__name(prog));
			die(5, "attach", e);
		}
		links[nl++] = l;
	}
	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(rbm), on_rec, NULL, NULL);
	if (!rb)
		die(6, "ring buffer", errno);

	if (nl != nload)
		die(5, "attach (program count)", EINVAL);
	fprintf(stderr, "READY entry=%s progs=%d rb_bytes=%llu fault=%d fault_idx=%d fault_cgid=%llu stall_ms=%d chunk_bytes=%d max_chunks=%d "
		"sizes exec=%zu chunk=%zu end=%zu fail=%zu anom=%zu progstat=%zu nctr=%d\n",
		entry, nl, rb_bytes, fault, fault_idx, fault_cgid, stall_ms, CHUNK, MAX_CHUNKS,
		sizeof(struct rec_exec), sizeof(struct rec_chunk), sizeof(struct rec_end), sizeof(struct rec_fail), sizeof(struct rec_anom), sizeof(struct rec_progstat), NCTR);
	fflush(stderr);

	if (stall_ms > 0) {               /* test option (loss control): do not consume for stall_ms */
		struct timespec ts = { stall_ms / 1000, (long)(stall_ms % 1000) * 1000000L };
		while (nanosleep(&ts, &ts) && errno == EINTR && !stop_flag)
			;
	}
	int code = 0;
	while (!stop_flag) {
		err = ring_buffer__poll(rb, 100);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "ERROR: poll: %s (%d)\n", strerror(-err), err);
			code = 7;
			break;
		}
		if (write_err)
			break;
	}
	while (ring_buffer__consume(rb) > 0)
		;
	for (int i = 0; i < nl; i++)
		bpf_link__destroy(links[i]);
	struct timespec settle = { 0, 100 * 1000000L };
	nanosleep(&settle, NULL);
	while (ring_buffer__consume(rb) > 0)
		;

	__u32 pi = 0;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__autoload(prog))
			continue;
		struct bpf_prog_info info;
		__u32 ilen = sizeof(info);
		memset(&info, 0, sizeof(info));
		struct rec_progstat ps;
		memset(&ps, 0, sizeof(ps));
		ps.type = R_PROGSTAT;
		ps.idx = pi++;
		snprintf(ps.name, sizeof(ps.name), "%s", bpf_program__name(prog));
		if (bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &ilen)) {
			fprintf(stderr, "ERROR: prog info %s: %s\n", ps.name, strerror(errno));
			code = code ? code : 6;
			continue;
		}
		ps.run_cnt = info.run_cnt;
		ps.run_time_ns = info.run_time_ns;
		ps.recursion_misses = info.recursion_misses;
		on_rec(NULL, &ps, sizeof(ps));
	}
	close(stats_fd);
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0)
		die(6, "possible cpus", ncpu);
	__u64 *vals = calloc((size_t)ncpu, sizeof(__u64));
	struct { __u32 type, n; __u64 records; __u64 v[NCTR]; } cr;
	memset(&cr, 0, sizeof(cr));
	cr.type = R_COUNTERS;
	cr.n = NCTR;
	for (__u32 k = 0; k < NCTR; k++) {
		if (bpf_map_lookup_elem(bpf_map__fd(ctrm), &k, vals)) {
			fprintf(stderr, "ERROR: counters: %s\n", strerror(errno));
			code = code ? code : 6;
			continue;
		}
		for (int j = 0; j < ncpu; j++)
			cr.v[k] += vals[j];
	}
	cr.records = nrec;
	on_rec(NULL, &cr, sizeof(cr));
	if (fflush(stdout) || write_err) {
		fprintf(stderr, "ERROR: output: write failed\n");
		code = 8;
	}
	ring_buffer__free(rb);
	bpf_object__close(obj);
	fprintf(stderr, "STOPPED records=%llu code=%d\n", (unsigned long long)nrec, code);
	return code;
}
