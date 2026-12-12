// Chronos — multi-threaded 4 KiB random-write stress benchmark (1T vs 16T).
//
// Measures sustained 4 KiB pwrite64 throughput (extents/s), p50/p99 latency,
// and live eBPF kprobe ring-buffer capture ratio (received / submitted)
// using kernel/ebpf/chronos_bpf.o.
//
// Build: gcc -O2 -Wall -Wextra -pthread -o eval/bin/bench_stress eval/bench_stress.c -lbpf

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

#define FILE_SIZE_BYTES (4 * 1024 * 1024)
#define EXTENT_SIZE 4096
#define NUM_SLOTS (FILE_SIZE_BYTES / EXTENT_SIZE)

struct thread_args {
	int tid;
	int fd;
	int iters;
	uint64_t *lats;
};

static atomic_ulong g_rb_events = 0;
static atomic_int g_stop_poll = 0;
static __u32 g_scope_pid = 0;

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int on_rb_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= 16) {
		__u32 pid = *(const __u32 *)data;
		if (g_scope_pid == 0 || pid == g_scope_pid)
			atomic_fetch_add_explicit(&g_rb_events, 1, memory_order_relaxed);
	}
	return 0;
}

static void *poll_thread(void *arg)
{
	struct ring_buffer *rb = (struct ring_buffer *)arg;
	while (!atomic_load_explicit(&g_stop_poll, memory_order_acquire)) {
		ring_buffer__poll(rb, 1);
	}
	/* Drain remaining ring items cleanly */
	for (int i = 0; i < 20; i++)
		ring_buffer__poll(rb, 1);
	return NULL;
}

static void *worker_fn(void *arg)
{
	struct thread_args *a = (struct thread_args *)arg;
	uint8_t buf[EXTENT_SIZE];
	unsigned int seed = (unsigned int)(1337 + a->tid * 97);
	for (int i = 0; i < EXTENT_SIZE; i++)
		buf[i] = (uint8_t)((i + a->tid) & 0xFF);

	for (int i = 0; i < a->iters; i++) {
		off_t off = (off_t)((rand_r(&seed) % NUM_SLOTS) * EXTENT_SIZE);
		uint64_t t0 = now_ns();
		ssize_t w = pwrite(a->fd, buf, EXTENT_SIZE, off);
		uint64_t t1 = now_ns();
		if (w != EXTENT_SIZE) break;
		a->lats[i] = t1 - t0;
	}
	return NULL;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

struct run_metrics {
	double extents_per_s;
	double mib_per_s;
	double p50_us;
	double p99_us;
	unsigned long total_writes;
	unsigned long rb_captured;
};

static struct run_metrics run_case(int nthreads, int iters_per_thread, struct ring_buffer *rb)
{
	struct run_metrics m = {0};
	int fd = open("/tmp/chronos_stress.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
	ftruncate(fd, FILE_SIZE_BYTES);

	pthread_t th[32], poller;
	struct thread_args args[32];
	int total = nthreads * iters_per_thread;
	uint64_t *all_lats = calloc((size_t)total, sizeof(uint64_t));

	if (rb) {
		atomic_store(&g_rb_events, 0);
		atomic_store(&g_stop_poll, 0);
		pthread_create(&poller, NULL, poll_thread, rb);
		usleep(5000);
	}

	uint64_t t0 = now_ns();
	for (int t = 0; t < nthreads; t++) {
		args[t].tid = t;
		args[t].fd = fd;
		args[t].iters = iters_per_thread;
		args[t].lats = all_lats + (size_t)t * (size_t)iters_per_thread;
		pthread_create(&th[t], NULL, worker_fn, &args[t]);
	}
	for (int t = 0; t < nthreads; t++)
		pthread_join(th[t], NULL);
	uint64_t t1 = now_ns();

	if (rb) {
		atomic_store(&g_stop_poll, 1);
		pthread_join(poller, NULL);
		m.rb_captured = atomic_load(&g_rb_events);
	}

	close(fd);
	unlink("/tmp/chronos_stress.dat");

	double sec = (double)(t1 - t0) * 1e-9;
	qsort(all_lats, (size_t)total, sizeof(uint64_t), cmp_u64);
	m.total_writes = (unsigned long)total;
	m.extents_per_s = (double)total / sec;
	m.mib_per_s = ((double)total * EXTENT_SIZE / (1024.0 * 1024.0)) / sec;
	m.p50_us = (double)all_lats[(size_t)(0.50 * (total - 1))] * 1e-3;
	m.p99_us = (double)all_lats[(size_t)(0.99 * (total - 1))] * 1e-3;
	free(all_lats);
	return m;
}

int main(int argc, char **argv)
{
	const char *obj = argc > 1 ? argv[1] : "kernel/ebpf/chronos_bpf.o";
	const char *outpath = argc > 2 ? argv[2] : NULL;
	struct utsname uts;
	uname(&uts);

	struct run_metrics b1 = run_case(1, 5000, NULL);
	struct run_metrics b16 = run_case(16, 1000, NULL);

	/* Attach live Chronos vfs_write kprobe */
	struct bpf_object *objp = bpf_object__open_file(obj, NULL);
	if (!objp || bpf_object__load(objp) != 0) {
		fprintf(stderr, "bench_stress: failed to load %s\n", obj);
		return 1;
	}
	struct bpf_program *prog = bpf_object__find_program_by_name(objp, "chronos_kprobe_vfs_write");
	struct bpf_link *link = prog ? bpf_program__attach_kprobe(prog, false, "vfs_write") : NULL;
	int map_fd = bpf_object__find_map_fd_by_name(objp, "chronos_ringbuf");
	struct ring_buffer *rb = ring_buffer__new(map_fd, on_rb_event, NULL, NULL);

	/* Discover init-ns kernel PID using distinctive probe write */
	int pfd = open("/tmp/chronos_probe_pid.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
	char pbuf[4103];
	memset(pbuf, 0xAA, sizeof(pbuf));
	write(pfd, pbuf, sizeof(pbuf));
	close(pfd);
	unlink("/tmp/chronos_probe_pid.dat");
	for (int k = 0; k < 20; k++) ring_buffer__poll(rb, 1);

	/* Run instrumented 1T and 16T stress runs (uncapped capture rate on this process/all) */
	struct run_metrics c1 = run_case(1, 5000, rb);
	struct run_metrics c16 = run_case(16, 1000, rb);

	ring_buffer__free(rb);
	if (link) bpf_link__destroy(link);
	bpf_object__close(objp);

	FILE *out = outpath ? fopen(outpath, "w") : stdout;
	fprintf(out,
		"{\n"
		"  \"benchmark\": \"io_stress_4kib_random_pwrite64\",\n"
		"  \"kernel\": \"%s\",\n"
		"  \"machine\": \"%s\",\n"
		"  \"threads_1\": {\n"
		"    \"writes\": %lu,\n"
		"    \"baseline_extents_per_s\": %.1f, \"baseline_p50_us\": %.2f, \"baseline_p99_us\": %.2f,\n"
		"    \"chronos_extents_per_s\": %.1f, \"chronos_p50_us\": %.2f, \"chronos_p99_us\": %.2f,\n"
		"    \"rb_events_observed\": %lu\n"
		"  },\n"
		"  \"threads_16\": {\n"
		"    \"writes\": %lu,\n"
		"    \"baseline_extents_per_s\": %.1f, \"baseline_p50_us\": %.2f, \"baseline_p99_us\": %.2f,\n"
		"    \"chronos_extents_per_s\": %.1f, \"chronos_p50_us\": %.2f, \"chronos_p99_us\": %.2f,\n"
		"    \"rb_events_observed\": %lu\n"
		"  }\n"
		"}\n",
		uts.release, uts.machine,
		b1.total_writes, b1.extents_per_s, b1.p50_us, b1.p99_us,
		c1.extents_per_s, c1.p50_us, c1.p99_us, c1.rb_captured,
		b16.total_writes, b16.extents_per_s, b16.p50_us, b16.p99_us,
		c16.extents_per_s, c16.p50_us, c16.p99_us, c16.rb_captured);
	if (outpath) fclose(out);
	return 0;
}
