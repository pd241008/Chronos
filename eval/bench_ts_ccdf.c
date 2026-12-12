// Chronos — Live Tail-Latency CCDF (p50 -> p99.99) and fsync-Race Capture
// Verification on Linux 6.18.58 using kernel/ebpf/chronos_bpf.o (zero simulation).
//
// Build: gcc -O2 -Wall -Wextra -pthread -o eval/bin/bench_ts_ccdf eval/bench_ts_ccdf.c -lbpf

#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define EXTENT_SZ 4096
#define FILE_SZ (8 * 1024 * 1024)
#define SLOTS (FILE_SZ / EXTENT_SZ)

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static atomic_ulong g_rb_consumed = 0;
static atomic_int g_stop_all = 0;
static __u32 g_scope_pid = 0;
static __u64 g_probe_magic_sz = 4103;
static atomic_uint g_discovered_pid = 0;

static int on_rb(void *ctx, void *data, size_t sz)
{
	(void)ctx;
	if (sz >= 32) {
		__u32 pid = *(const __u32 *)data;
		__u64 ext_sz = *(const __u64 *)((const uint8_t *)data + 24);
		if (ext_sz == g_probe_magic_sz) {
			atomic_store_explicit(&g_discovered_pid, pid, memory_order_release);
			return 0;
		}
		if (g_scope_pid == 0 || pid == g_scope_pid)
			atomic_fetch_add_explicit(&g_rb_consumed, 1, memory_order_relaxed);
	}
	return 0;
}

static __u32 discover_kernel_pid(struct bpf_object *obj, struct ring_buffer *rb)
{
	g_scope_pid = 0;
	atomic_store(&g_discovered_pid, 0);
	int pfd = open("/tmp/chronos_pid_probe.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
	uint8_t pbuf[4103];
	memset(pbuf, 0xAA, sizeof(pbuf));
	if (write(pfd, pbuf, sizeof(pbuf)) < 0) {}
	close(pfd);
	unlink("/tmp/chronos_pid_probe.dat");
	for (int i = 0; i < 30; i++) {
		ring_buffer__poll(rb, 1);
		__u32 d = atomic_load(&g_discovered_pid);
		if (d != 0) {
			__u32 k0 = 0;
			int tfd = bpf_object__find_map_fd_by_name(obj, "chronos_target_pid");
			if (tfd >= 0) bpf_map_update_elem(tfd, &k0, &d, BPF_ANY);
			return d;
		}
	}
	return 0;
}

static void *poller_fn(void *arg)
{
	struct ring_buffer *rb = (struct ring_buffer *)arg;
	while (!atomic_load_explicit(&g_stop_all, memory_order_acquire))
		ring_buffer__poll(rb, 1);
	for (int i = 0; i < 20; i++)
		ring_buffer__poll(rb, 1);
	return NULL;
}

struct ccdf_arg {
	int tid;
	int fd;
	int iters;
	uint64_t *lats;
};

static void *ccdf_worker(void *arg)
{
	struct ccdf_arg *a = (struct ccdf_arg *)arg;
	uint8_t buf[EXTENT_SZ];
	unsigned int seed = (unsigned int)(7001 + a->tid * 31);
	for (int i = 0; i < EXTENT_SZ; i++) buf[i] = (uint8_t)((i * 7 + a->tid) & 0xFF);

	for (int i = 0; i < a->iters; i++) {
		off_t off = (off_t)((rand_r(&seed) % SLOTS) * EXTENT_SZ);
		uint64_t t0 = now_ns();
		ssize_t w = pwrite(a->fd, buf, EXTENT_SZ, off);
		uint64_t t1 = now_ns();
		if (w != EXTENT_SZ) break;
		a->lats[i] = t1 - t0;
	}
	return NULL;
}

struct ccdf_stats {
	double p50, p75, p90, p95, p98, p99, p995, p999, p9999;
	size_t n;
	unsigned long captured;
};

static struct ccdf_stats run_ccdf(int fd, int nthreads, int per_thread, int use_ebpf)
{
	struct bpf_object *obj = NULL;
	struct bpf_link *lnk = NULL;
	struct ring_buffer *rb = NULL;
	pthread_t pth;
	if (use_ebpf) {
		libbpf_set_print(NULL);
		obj = bpf_object__open_file("kernel/ebpf/chronos_bpf.o", NULL);
		bpf_object__load(obj);
		struct bpf_program *p = bpf_object__find_program_by_name(obj, "chronos_kprobe_vfs_write");
		lnk = bpf_program__attach(p);
		int rb_fd = bpf_object__find_map_fd_by_name(obj, "chronos_ringbuf");
		rb = ring_buffer__new(rb_fd, on_rb, NULL, NULL);
		g_scope_pid = discover_kernel_pid(obj, rb);
		atomic_store(&g_stop_all, 0);
		atomic_store(&g_rb_consumed, 0);
		pthread_create(&pth, NULL, poller_fn, rb);
		usleep(2000);
	}

	size_t total = (size_t)nthreads * (size_t)per_thread;
	uint64_t *all = calloc(total, sizeof(uint64_t));
	struct ccdf_arg args[32];
	pthread_t ths[32];
	for (int t = 0; t < nthreads; t++) {
		args[t].tid = t;
		args[t].fd = fd;
		args[t].iters = per_thread;
		args[t].lats = all + (size_t)t * (size_t)per_thread;
		pthread_create(&ths[t], NULL, ccdf_worker, &args[t]);
	}
	for (int t = 0; t < nthreads; t++) pthread_join(ths[t], NULL);

	unsigned long cap = 0;
	if (use_ebpf) {
		usleep(4000);
		atomic_store(&g_stop_all, 1);
		pthread_join(pth, NULL);
		cap = atomic_load(&g_rb_consumed);
		ring_buffer__free(rb);
		bpf_link__destroy(lnk);
		bpf_object__close(obj);
	}

	qsort(all, total, sizeof(uint64_t), cmp_u64);
	struct ccdf_stats s = {
		.p50      = (double)all[(size_t)(total * 0.50)] / 1e3,
		.p75      = (double)all[(size_t)(total * 0.75)] / 1e3,
		.p90      = (double)all[(size_t)(total * 0.90)] / 1e3,
		.p95      = (double)all[(size_t)(total * 0.95)] / 1e3,
		.p98      = (double)all[(size_t)(total * 0.98)] / 1e3,
		.p99      = (double)all[(size_t)(total * 0.99)] / 1e3,
		.p995     = (double)all[(size_t)(total * 0.995)] / 1e3,
		.p999     = (double)all[(size_t)(total * 0.999)] / 1e3,
		.p9999    = (double)all[(size_t)(total * 0.9999)] / 1e3,
		.n        = total,
		.captured = cap
	};
	free(all);
	return s;
}

static void run_fsync_race(const char *path, int *writes_out, unsigned long *captured_out)
{
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	uint8_t buf[EXTENT_SZ];
	memset(buf, 0xCA, EXTENT_SZ);

	libbpf_set_print(NULL);
	struct bpf_object *obj = bpf_object__open_file("kernel/ebpf/chronos_bpf.o", NULL);
	bpf_object__load(obj);
	struct bpf_program *p = bpf_object__find_program_by_name(obj, "chronos_kprobe_vfs_write");
	struct bpf_link *lnk = bpf_program__attach(p);
	int rb_fd = bpf_object__find_map_fd_by_name(obj, "chronos_ringbuf");
	struct ring_buffer *rb = ring_buffer__new(rb_fd, on_rb, NULL, NULL);
	g_scope_pid = discover_kernel_pid(obj, rb);

	atomic_store(&g_stop_all, 0);
	atomic_store(&g_rb_consumed, 0);
	pthread_t pth;
	pthread_create(&pth, NULL, poller_fn, rb);

	const int N = 200;
	for (int i = 0; i < N; i++) {
		if (pwrite(fd, buf, EXTENT_SZ, (off_t)((i % 64) * EXTENT_SZ)) < 0) {}
		fdatasync(fd);
	}
	usleep(5000);
	atomic_store(&g_stop_all, 1);
	pthread_join(pth, NULL);
	*writes_out = N;
	*captured_out = atomic_load(&g_rb_consumed);

	ring_buffer__free(rb);
	bpf_link__destroy(lnk);
	bpf_object__close(obj);
	close(fd);
	unlink(path);
}

int main(void)
{
	g_scope_pid = 0;
	struct utsname uts;
	uname(&uts);

	const char *f_ccdf = "/tmp/chronos_ccdf.dat";
	uint8_t *zeros = calloc(1, FILE_SZ);
	int fd_c = open(f_ccdf, O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (write(fd_c, zeros, FILE_SZ) != FILE_SZ) return 1;
	free(zeros);

	struct ccdf_stats b1  = run_ccdf(fd_c, 1, 20000, 0);
	struct ccdf_stats c1  = run_ccdf(fd_c, 1, 20000, 1);
	struct ccdf_stats b16 = run_ccdf(fd_c, 16, 1500, 0);
	struct ccdf_stats c16 = run_ccdf(fd_c, 16, 1500, 1);

	int fs_writes = 0;
	unsigned long fs_cap = 0;
	run_fsync_race("/tmp/chronos_fsync.dat", &fs_writes, &fs_cap);

	close(fd_c);
	unlink(f_ccdf);

	printf("=== Live Tail CCDF (%s %s) ===\n", uts.sysname, uts.release);
	printf("1T Base  (n=%zu): p50=%.2f p90=%.2f p99=%.2f p99.9=%.2f p99.99=%.2f us\n", b1.n, b1.p50, b1.p90, b1.p99, b1.p999, b1.p9999);
	printf("1T eBPF  (n=%zu, cap=%lu): p50=%.2f p90=%.2f p99=%.2f p99.9=%.2f p99.99=%.2f us\n", c1.n, c1.captured, c1.p50, c1.p90, c1.p99, c1.p999, c1.p9999);
	printf("16T Base (n=%zu): p50=%.2f p90=%.2f p99=%.2f p99.9=%.2f p99.99=%.2f us\n", b16.n, b16.p50, b16.p90, b16.p99, b16.p999, b16.p9999);
	printf("16T eBPF (n=%zu, cap=%lu): p50=%.2f p90=%.2f p99=%.2f p99.9=%.2f p99.99=%.2f us\n", c16.n, c16.captured, c16.p50, c16.p90, c16.p99, c16.p999, c16.p9999);
	printf("fsync-race: writes=%d captured=%lu\n", fs_writes, fs_cap);

	FILE *jf = fopen("eval/results/ts_ccdf_evasion.json", "w");
	fprintf(jf, "{\n  \"kernel\": \"%s %s\",\n", uts.sysname, uts.release);
	fprintf(jf, "  \"ccdf\": {\n");
	fprintf(jf, "    \"base_1t\": {\"n\": %zu, \"captured\": %lu, \"p50\": %.3f, \"p75\": %.3f, \"p90\": %.3f, \"p95\": %.3f, \"p98\": %.3f, \"p99\": %.3f, \"p995\": %.3f, \"p999\": %.3f, \"p9999\": %.3f},\n", b1.n, b1.captured, b1.p50, b1.p75, b1.p90, b1.p95, b1.p98, b1.p99, b1.p995, b1.p999, b1.p9999);
	fprintf(jf, "    \"ebpf_1t\": {\"n\": %zu, \"captured\": %lu, \"p50\": %.3f, \"p75\": %.3f, \"p90\": %.3f, \"p95\": %.3f, \"p98\": %.3f, \"p99\": %.3f, \"p995\": %.3f, \"p999\": %.3f, \"p9999\": %.3f},\n", c1.n, c1.captured, c1.p50, c1.p75, c1.p90, c1.p95, c1.p98, c1.p99, c1.p995, c1.p999, c1.p9999);
	fprintf(jf, "    \"base_16t\": {\"n\": %zu, \"captured\": %lu, \"p50\": %.3f, \"p75\": %.3f, \"p90\": %.3f, \"p95\": %.3f, \"p98\": %.3f, \"p99\": %.3f, \"p995\": %.3f, \"p999\": %.3f, \"p9999\": %.3f},\n", b16.n, b16.captured, b16.p50, b16.p75, b16.p90, b16.p95, b16.p98, b16.p99, b16.p995, b16.p999, b16.p9999);
	fprintf(jf, "    \"ebpf_16t\": {\"n\": %zu, \"captured\": %lu, \"p50\": %.3f, \"p75\": %.3f, \"p90\": %.3f, \"p95\": %.3f, \"p98\": %.3f, \"p99\": %.3f, \"p995\": %.3f, \"p999\": %.3f, \"p9999\": %.3f}\n  },\n", c16.n, c16.captured, c16.p50, c16.p75, c16.p90, c16.p95, c16.p98, c16.p99, c16.p995, c16.p999, c16.p9999);
	fprintf(jf, "  \"fsync_race\": {\"writes\": %d, \"captured\": %lu}\n}\n", fs_writes, fs_cap);
	fclose(jf);
	return 0;
}
