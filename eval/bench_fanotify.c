// Chronos — Synchronous fanotify Permission Baseline vs Live chronos_bpf.o
//
// Measures real host open+read+write loop latency & throughput across:
//   (1) Uninstrumented Linux VFS baseline
//   (2) Userspace synchronous fanotify(FAN_CLASS_CONTENT | FAN_OPEN_PERM | FAN_ACCESS_PERM)
//   (3) Live kernel/ebpf/chronos_bpf.o kprobe/vfs_write interception
//
// Build: gcc -O2 -Wall -Wextra -pthread -o eval/bin/bench_fanotify eval/bench_fanotify.c -lbpf

#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define ITERS 1000
#define BLOCK_SZ 4096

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

static atomic_int g_fan_stop = 0;
static atomic_ulong g_fan_perm_events = 0;
static int g_fan_fd = -1;

static void *fan_responder(void *arg)
{
	(void)arg;
	char buf[8192];
	struct pollfd pfd = { .fd = g_fan_fd, .events = POLLIN };
	while (!atomic_load_explicit(&g_fan_stop, memory_order_acquire)) {
		int pr = poll(&pfd, 1, 5);
		if (pr <= 0) continue;
		ssize_t len = read(g_fan_fd, buf, sizeof(buf));
		if (len <= 0) continue;
		const struct fanotify_event_metadata *meta =
		    (const struct fanotify_event_metadata *)buf;
		while (FAN_EVENT_OK(meta, len)) {
			if (meta->mask & (FAN_OPEN_PERM | FAN_ACCESS_PERM)) {
				struct fanotify_response resp = {
					.fd = meta->fd,
					.response = FAN_ALLOW
				};
				if (write(g_fan_fd, &resp, sizeof(resp)) < 0) {
					/* ignore */
				}
				atomic_fetch_add_explicit(&g_fan_perm_events, 1, memory_order_relaxed);
			}
			if (meta->fd >= 0) close(meta->fd);
			meta = FAN_EVENT_NEXT(meta, len);
		}
	}
	return NULL;
}

static atomic_int g_rb_stop = 0;
static atomic_ulong g_rb_events = 0;
static int on_rb(void *ctx, void *data, size_t sz)
{
	(void)ctx; (void)data; (void)sz;
	atomic_fetch_add_explicit(&g_rb_events, 1, memory_order_relaxed);
	return 0;
}

static void *rb_poller(void *arg)
{
	struct ring_buffer *rb = (struct ring_buffer *)arg;
	while (!atomic_load_explicit(&g_rb_stop, memory_order_acquire))
		ring_buffer__poll(rb, 1);
	return NULL;
}

struct metrics {
	double ops_per_s;
	double p50_us;
	double p99_us;
	unsigned long events;
};

static struct metrics run_workload(const char *path)
{
	uint64_t *lats = calloc(ITERS, sizeof(uint64_t));
	uint8_t wbuf[BLOCK_SZ];
	memset(wbuf, 0xA5, sizeof(wbuf));

	/* Warmup */
	for (int i = 0; i < 50; i++) {
		int fd = open(path, O_RDWR);
		if (fd >= 0) {
			ssize_t r = pread(fd, wbuf, BLOCK_SZ, 0);
			(void)r;
			if (pwrite(fd, wbuf, BLOCK_SZ, 0) < 0) {}
			close(fd);
		}
	}

	uint64_t t_start = now_ns();
	for (int i = 0; i < ITERS; i++) {
		uint64_t t0 = now_ns();
		int fd = open(path, O_RDWR);
		if (fd >= 0) {
			ssize_t r = pread(fd, wbuf, BLOCK_SZ, 0);
			(void)r;
			if (pwrite(fd, wbuf, BLOCK_SZ, 0) < 0) {}
			close(fd);
		}
		lats[i] = now_ns() - t0;
	}
	uint64_t elapsed = now_ns() - t_start;
	qsort(lats, ITERS, sizeof(uint64_t), cmp_u64);
	struct metrics m = {
		.ops_per_s = (double)ITERS * 1e9 / (double)elapsed,
		.p50_us = (double)lats[(size_t)(ITERS * 0.50)] / 1e3,
		.p99_us = (double)lats[(size_t)(ITERS * 0.99)] / 1e3,
		.events = 0
	};
	free(lats);
	return m;
}

int main(void)
{
	const char *dir = "/tmp/chronos_fan_dir";
	const char *fpath = "/tmp/chronos_fan_dir/target.bin";
	mkdir(dir, 0755);
	int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (fd < 0) { perror("open target"); return 1; }
	uint8_t init[BLOCK_SZ] = {0};
	if (write(fd, init, BLOCK_SZ) != BLOCK_SZ) { perror("init"); return 1; }
	close(fd);

	struct utsname uts;
	uname(&uts);

	/* 1. Baseline */
	struct metrics base = run_workload(fpath);

	/* 2. fanotify FAN_CLASS_CONTENT (FAN_OPEN_PERM | FAN_ACCESS_PERM) */
	struct metrics fan_m = {0};
	int fan_ok = 0;
	g_fan_fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_CONTENT, O_RDWR | O_LARGEFILE);
	if (g_fan_fd >= 0) {
		if (fanotify_mark(g_fan_fd, FAN_MARK_ADD,
		                  FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_EVENT_ON_CHILD,
		                  AT_FDCWD, dir) == 0) {
			fan_ok = 1;
			pthread_t th;
			atomic_store(&g_fan_stop, 0);
			atomic_store(&g_fan_perm_events, 0);
			pthread_create(&th, NULL, fan_responder, NULL);
			usleep(5000);
			fan_m = run_workload(fpath);
			fan_m.events = atomic_load(&g_fan_perm_events);
			atomic_store(&g_fan_stop, 1);
			pthread_join(th, NULL);
		} else {
			perror("fanotify_mark dir");
		}
		close(g_fan_fd);
	} else {
		perror("fanotify_init");
	}

	/* 3. Live Chronos kprobe/vfs_write */
	struct metrics chr_m = {0};
	libbpf_set_print(NULL);
	struct bpf_object *obj = bpf_object__open_file("kernel/ebpf/chronos_bpf.o", NULL);
	if (!obj || bpf_object__load(obj) != 0) {
		fprintf(stderr, "chronos_bpf.o load failed\n");
		return 1;
	}
	struct bpf_program *p = bpf_object__find_program_by_name(obj, "chronos_kprobe_vfs_write");
	if (!p) { fprintf(stderr, "program chronos_kprobe_vfs_write not found\n"); return 1; }
	struct bpf_link *lnk = bpf_program__attach(p);
	int rb_fd = bpf_object__find_map_fd_by_name(obj, "chronos_ringbuf");
	struct ring_buffer *rb = ring_buffer__new(rb_fd, on_rb, NULL, NULL);
	pthread_t rb_th;
	atomic_store(&g_rb_stop, 0);
	atomic_store(&g_rb_events, 0);
	pthread_create(&rb_th, NULL, rb_poller, rb);
	chr_m = run_workload(fpath);
	usleep(5000);
	atomic_store(&g_rb_stop, 1);
	pthread_join(rb_th, NULL);
	chr_m.events = atomic_load(&g_rb_events);
	ring_buffer__free(rb);
	bpf_link__destroy(lnk);
	bpf_object__close(obj);

	unlink(fpath);
	rmdir(dir);

	printf("=== Baseline vs fanotify vs Live Chronos (%s %s) ===\n", uts.sysname, uts.release);
	printf("Baseline:     %8.1f ops/s | p50=%6.2f us | p99=%6.2f us\n", base.ops_per_s, base.p50_us, base.p99_us);
	if (fan_ok)
		printf("fanotify(%lu):%8.1f ops/s | p50=%6.2f us | p99=%6.2f us (%.2fx slower p99)\n",
		       fan_m.events, fan_m.ops_per_s, fan_m.p50_us, fan_m.p99_us,
		       fan_m.p99_us / (base.p99_us > 0 ? base.p99_us : 1));
	printf("Chronos(%lu): %8.1f ops/s | p50=%6.2f us | p99=%6.2f us (%.2fx vs fanotify p99)\n",
	       chr_m.events, chr_m.ops_per_s, chr_m.p50_us, chr_m.p99_us,
	       fan_ok ? (fan_m.p99_us / chr_m.p99_us) : 0.0);

	FILE *jf = fopen("eval/results/fanotify_baseline.json", "w");
	if (jf) {
		fprintf(jf,
		        "{\n  \"kernel\": \"%s %s\",\n  \"iters\": %d,\n  \"fan_ok\": %d,\n"
		        "  \"baseline\": {\"ops_s\": %.2f, \"p50_us\": %.3f, \"p99_us\": %.3f},\n"
		        "  \"fanotify_perm\": {\"ops_s\": %.2f, \"p50_us\": %.3f, \"p99_us\": %.3f, \"perm_events\": %lu},\n"
		        "  \"chronos_ebpf\": {\"ops_s\": %.2f, \"p50_us\": %.3f, \"p99_us\": %.3f, \"rb_events\": %lu}\n}\n",
		        uts.sysname, uts.release, ITERS, fan_ok,
		        base.ops_per_s, base.p50_us, base.p99_us,
		        fan_m.ops_per_s, fan_m.p50_us, fan_m.p99_us, fan_m.events,
		        chr_m.ops_per_s, chr_m.p50_us, chr_m.p99_us, chr_m.events);
		fclose(jf);
	}
	return 0;
}
