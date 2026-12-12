// Chronos — end-to-end interception benchmark.
//
// Loads the eBPF object, attaches the vfs_write / security_file_permission
// kprobes, and measures:
//   * baseline pwrite64 latency without Chronos attached
//   * pwrite64 latency with Chronos attached (interception overhead)
//   * probe -> ring-buffer descriptor delivery latency
//
// Emits machine-readable JSON so figures can be regenerated from measured
// data. This measures the metadata-capture prototype only; it does NOT
// exercise pre-image restoration (not implemented in the current eBPF layer).
//
// Usage: bench_e2e [object.o] [output.json]

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#define WARMUP_ITERS 200
#define MEASURE_ITERS 1000
#define PAYLOAD_SIZE 4096
#define PROBE_SIZE (PAYLOAD_SIZE + 7) /* distinctive size for tgid discovery */
#define POLL_TIMEOUT_MS 20

#pragma pack(push, 1)
struct bench_desc {
	__u32 pid;
	__u32 tid;
	__u64 ts_ns;
	__u64 ino;
	__u64 size;
	__u64 offset;
	__u32 fd;
	__u32 dev_major;
	__u32 dev_minor;
	__u8 mode;
	__u8 pad0[3];
	__u8 magic[16];
	__u8 magic_delta;
	__u8 pad1[3];
	__s32 entropy_fixed;
	__u8 pad2[4];
};
#pragma pack(pop)

static __u32 g_target_pid;
static __u32 g_probe_pid;
static __u64 g_probe_size;
static volatile int g_got;
static __u64 g_detect_ns[MEASURE_ITERS];
static __u32 g_detect_count;
static __u32 g_missing;
static int g_verbose;
static int g_dbg_count;

static __u64 now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static int on_event(void *ctx, void *data, size_t size)
{
	struct bench_desc *d = data;
	__u64 now;

	(void)ctx;
	if (size < sizeof(*d))
		return 0;
	if (g_verbose && d->size > 0 && g_dbg_count < 20) {
		fprintf(stderr, "bench_e2e: dbg pid=%u target=%u size=%llu\n",
			d->pid, g_target_pid, (unsigned long long)d->size);
		g_dbg_count++;
	}

	/* Probe phase: discover this process's kernel-visible tgid from a
	 * write of a distinctive size (BPF reports init-namespace ids). */
	if (g_probe_size) {
		if (d->size == g_probe_size && d->pid != 0 && g_probe_pid == 0)
			g_probe_pid = d->pid;
		g_got = 1;
		return 0;
	}

	if (d->pid != g_target_pid || d->size != PAYLOAD_SIZE || g_got)
		return 0;

	now = now_ns();
	if (g_detect_count < MEASURE_ITERS)
		g_detect_ns[g_detect_count++] = now - d->ts_ns;
	g_got = 1;

	if (g_verbose)
		fprintf(stderr, "bench_e2e: desc pid=%u size=%llu deliver=%llu ns\n",
			d->pid, (unsigned long long)d->size,
			(unsigned long long)(now - d->ts_ns));
	return 0;
}

static int cmp_u64(const void *a, const void *b)
{
	__u64 x = *(__u64 *)a, y = *(__u64 *)b;
	return (x > y) - (x < y);
}

struct stats {
	double mean;
	__u64 p50;
	__u64 p99;
	__u64 min;
	__u64 max;
};

static struct stats summarize(__u64 *v, __u32 n)
{
	struct stats s = {0, 0, 0, 0, 0};
	__u64 sum = 0;
	__u32 i;

	if (n == 0)
		return s;

	qsort(v, n, sizeof(__u64), cmp_u64);
	for (i = 0; i < n; i++)
		sum += v[i];
	s.mean = (double)sum / (double)n;
	s.p50 = v[(__u32)(0.50 * (n - 1))];
	s.p99 = v[(__u32)(0.99 * (n - 1))];
	s.min = v[0];
	s.max = v[n - 1];
	return s;
}

static int run_pwrites(int fd, const __u8 *payload, __u64 *out)
{
	int i;

	for (i = 0; i < WARMUP_ITERS; i++) {
		if (write(fd, payload, PAYLOAD_SIZE) != PAYLOAD_SIZE)
			return -1;
	}
	for (i = 0; i < MEASURE_ITERS; i++) {
		__u64 t0 = now_ns();
		ssize_t w = write(fd, payload, PAYLOAD_SIZE);
		__u64 t1 = now_ns();
		if (w != PAYLOAD_SIZE)
			return -1;
		out[i] = t1 - t0;
	}
	return 0;
}

static int run_pwrites_bpf(int fd, const __u8 *payload, struct ring_buffer *rb,
			   __u64 *out)
{
	int i;

	for (i = 0; i < MEASURE_ITERS; i++) {
		__u64 t0, t1;
		ssize_t w;

		g_got = 0;
		t0 = now_ns();
		w = write(fd, payload, PAYLOAD_SIZE);
		t1 = now_ns();
		if (w != PAYLOAD_SIZE)
			return -1;
		out[i] = t1 - t0;

		/* Poll until this write's descriptor arrives or we time out. */
		{
			int waited = 0;
			while (!g_got && waited < POLL_TIMEOUT_MS) {
				int n = ring_buffer__poll(rb, 1);
				if (n < 0 && n != -EINTR)
					break;
				waited++;
			}
		}
		if (!g_got)
			g_missing++;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *obj = argc > 1 ? argv[1] : "./chronos_bpf.o";
	const char *outpath = argc > 2 ? argv[2] : NULL;
	struct utsname uts;
	struct bpf_object *objp = NULL;
	struct bpf_program *prog;
	struct bpf_link *links[2] = {NULL, NULL};
	struct ring_buffer *rb = NULL;
	FILE *out = stdout;
	int map_fd, tfd, fd, err, i, rc = 1;
	static __u8 payload[PROBE_SIZE];
	static __u64 baseline[MEASURE_ITERS];
	static __u64 withbpf[MEASURE_ITERS];
	struct stats sb, sc, sd;
	double overhead_pct = 0.0;

	g_verbose = getenv("CHRONOS_BENCH_VERBOSE") != NULL;
	g_target_pid = getpid();

	if (access(obj, R_OK) != 0) {
		fprintf(stderr, "bench_e2e: cannot read %s (run make first)\n", obj);
		return 2;
	}

	if (uname(&uts) != 0) {
		strcpy(uts.release, "unknown");
		strcpy(uts.machine, "unknown");
	}

	for (i = 0; i < PAYLOAD_SIZE; i++)
		payload[i] = (__u8)((i * 131 + 17) & 0xff);

	fd = open("/tmp/chronos_bench_file", O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (fd < 0) {
		perror("bench_e2e: open");
		return 1;
	}

	/* Phase 1: baseline latency without Chronos attached. */
	if (run_pwrites(fd, payload, baseline) != 0) {
		fprintf(stderr, "bench_e2e: baseline pwrite failed\n");
		close(fd);
		return 1;
	}

	/* Phase 2: load + attach eBPF. */
	objp = bpf_object__open_file(obj, NULL);
	if (!objp) {
		fprintf(stderr, "bench_e2e: cannot open eBPF object\n");
		close(fd);
		return 1;
	}
	err = 	bpf_object__load(objp);
	if (err != 0) {
		fprintf(stderr, "bench_e2e: eBPF load failed: %d\n", err);
		goto out;
	}

	prog = bpf_object__find_program_by_name(objp,
						"chronos_kprobe_vfs_write");
	if (prog)
		links[0] = bpf_program__attach_kprobe(prog, false, "vfs_write");
	prog = bpf_object__find_program_by_name(objp,
				"chronos_kprobe_security_file_permission");
	if (prog)
		links[1] = bpf_program__attach_kprobe(prog, false,
				"security_file_permission");

	map_fd = bpf_object__find_map_fd_by_name(objp, "chronos_ringbuf");
	if (map_fd < 0) {
		fprintf(stderr, "bench_e2e: ringbuf map not found\n");
		goto out;
	}
	rb = ring_buffer__new(map_fd, on_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "bench_e2e: ring buffer reader failed\n");
		goto out;
	}

	/* Drain startup noise. */
	for (i = 0; i < 50; i++)
		ring_buffer__poll(rb, 0);

	/* Discover this process's kernel-visible tgid from a distinctive
	 * probe write, then scope capture to it. eBPF reports tgids in the
	 * init PID namespace, which may differ from userspace getpid(). */
	g_probe_size = PROBE_SIZE;
	if (fd >= 0) {
		int tries, k;
		for (tries = 0; tries < 8 && !g_probe_pid; tries++) {
			for (k = 0; k < 3; k++)
				write(fd, payload, PROBE_SIZE);
			for (k = 0; k < 50 && !g_probe_pid; k++)
				ring_buffer__poll(rb, 1);
		}
	}
	g_probe_size = 0;

	if (g_probe_pid) {
		g_target_pid = g_probe_pid;
		tfd = bpf_object__find_map_fd_by_name(objp, "chronos_target_pid");
		if (tfd >= 0) {
			__u32 key = 0, val = g_target_pid;
			bpf_map_update_elem(tfd, &key, &val, BPF_ANY);
		}
	} else {
		fprintf(stderr, "bench_e2e: could not discover kernel tgid; "
			"capture will match by size only\n");
	}

	/* Drain probe records before measurement. */
	for (i = 0; i < 50; i++)
		ring_buffer__poll(rb, 0);

	/* Phase 3: latency with Chronos attached + descriptor delivery. */
	if (run_pwrites_bpf(fd, payload, rb, withbpf) != 0) {
		fprintf(stderr, "bench_e2e: instrumented pwrite failed\n");
		goto out;
	}

	sb = summarize(baseline, MEASURE_ITERS);
	sc = summarize(withbpf, MEASURE_ITERS);
	sd = summarize(g_detect_ns, g_detect_count);
	if (sb.p99 > 0)
		overhead_pct = 100.0 * ((double)sc.p99 - (double)sb.p99) /
			       (double)sb.p99;

	if (outpath) {
		out = fopen(outpath, "w");
		if (!out) {
			fprintf(stderr, "bench_e2e: cannot open %s\n", outpath);
			out = stdout;
		}
	}

	fprintf(out,
		"{\n"
		"  \"benchmark\": \"interception\",\n"
		"  \"kernel\": \"%s\",\n"
		"  \"machine\": \"%s\",\n"
		"  \"samples\": %d,\n"
		"  \"captured\": %u,\n"
		"  \"missing\": %u,\n"
		"  \"write_latency_ns\": {\n"
		"    \"baseline_mean\": %.1f, \"baseline_p50\": %llu, \"baseline_p99\": %llu,\n"
		"    \"chronos_mean\": %.1f, \"chronos_p50\": %llu, \"chronos_p99\": %llu,\n"
		"    \"p99_overhead_pct\": %.2f\n"
		"  },\n"
		"  \"detect_latency_ns\": {\n"
		"    \"mean\": %.1f, \"p50\": %llu, \"p99\": %llu, \"min\": %llu, \"max\": %llu\n"
		"  }\n"
		"}\n",
		uts.release, uts.machine, MEASURE_ITERS,
		g_detect_count, g_missing,
		sb.mean, (unsigned long long)sb.p50, (unsigned long long)sb.p99,
		sc.mean, (unsigned long long)sc.p50, (unsigned long long)sc.p99,
		overhead_pct,
		sd.mean, (unsigned long long)sd.p50, (unsigned long long)sd.p99,
		(unsigned long long)sd.min, (unsigned long long)sd.max);

	if (out != stdout)
		fclose(out);
	rc = 0;

out:
	if (rb)
		ring_buffer__free(rb);
	if (links[0])
		bpf_link__destroy(links[0]);
	if (links[1])
		bpf_link__destroy(links[1]);
	if (objp)
		bpf_object__close(objp);
	close(fd);
	unlink("/tmp/chronos_bench_file");
	return rc;
}
