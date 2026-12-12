// Chronos — host microbenchmarks for the pure classification logic
// (fixed-point entropy, magic-byte delta, log2). Compiles on the host,
// independent of BPF headers, by including chronos_core.h.
//
// Emits machine-readable JSON so evaluation figures can be regenerated
// from measured data instead of hardcoded constants.
//
// Usage: bench_core [output.json]   (defaults to stdout)

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/utsname.h>

/* Map kernel-style types to host types so chronos_core.h compiles natively. */
typedef uint8_t  __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t  __s32;

#include "../chronos_core.h"

#define WARMUP_ITERS 10000
#define MEASURE_ITERS 1000000

static volatile __u64 g_sink;

static double now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static double bench_ns_per_op(void (*fn)(void), int iters)
{
	int i;
	double t0, t1;

	for (i = 0; i < WARMUP_ITERS; i++)
		fn();

	t0 = now_ns();
	for (i = 0; i < iters; i++)
		fn();
	t1 = now_ns();

	return (t1 - t0) / (double)iters;
}

/* ---- benchmark bodies ------------------------------------------------ */

static struct chronos_entropy_state g_st;

static void fill_histogram(void)
{
	__u32 i;
	memset(&g_st, 0, sizeof(g_st));
	for (i = 0; i < 256; i++)
		g_st.byte_hist[i] = 4;
	g_st.total_count = 1024;
}

static void bench_entropy_compute(void)
{
	g_sink += (__u64)(__s32)chronos_entropy_compute(&g_st);
}

static __u8 g_data[CHRONOS_ENTROPY_WINDOW];

static void bench_entropy_update(void)
{
	chronos_entropy_update(&g_st, g_data, CHRONOS_ENTROPY_WINDOW);
	g_sink += g_st.total_count;
}

static __u8 g_obs[16];
static __u8 g_exp[16];

static void bench_magic_delta(void)
{
	g_sink += chronos_magic_delta(g_obs, g_exp, 16);
}

static void bench_log2_fixed(void)
{
	g_sink += (__u64)(__s32)chronos_log2_fixed(256);
}

static void emit_json(FILE *out, const char *kernel, const char *machine,
		      double ent, double upd, double magic, double log2v)
{
	fprintf(out,
		"{\n"
		"  \"benchmark\": \"classification\",\n"
		"  \"kernel\": \"%s\",\n"
		"  \"machine\": \"%s\",\n"
		"  \"iterations\": %d,\n"
		"  \"results\": {\n"
		"    \"entropy_compute_64B\": {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"entropy_update_64B\":  {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"magic_delta_16B\":     {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"log2_fixed\":          {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f}\n"
		"  }\n"
		"}\n",
		kernel, machine, MEASURE_ITERS,
		ent, 1e9 / ent,
		upd, 1e9 / upd,
		magic, 1e9 / magic,
		log2v, 1e9 / log2v);
}

int main(int argc, char **argv)
{
	const char *outpath = argc > 1 ? argv[1] : NULL;
	struct utsname uts;
	FILE *out = stdout;
	double ent, upd, magic, log2v;
	int i;

	/* Deterministic but high-entropy-looking window. */
	for (i = 0; i < CHRONOS_ENTROPY_WINDOW; i++)
		g_data[i] = (__u8)((i * 37 + 11) & 0xff);
	for (i = 0; i < 16; i++) {
		g_obs[i] = (__u8)(i * 7);
		g_exp[i] = (__u8)(i * 7);
	}

	if (uname(&uts) != 0) {
		strcpy(uts.sysname, "unknown");
		strcpy(uts.machine, "unknown");
	}

	fill_histogram();
	ent = bench_ns_per_op(bench_entropy_compute, MEASURE_ITERS);

	fill_histogram();
	upd = bench_ns_per_op(bench_entropy_update, MEASURE_ITERS);

	magic = bench_ns_per_op(bench_magic_delta, MEASURE_ITERS);
	log2v = bench_ns_per_op(bench_log2_fixed, MEASURE_ITERS);

	if (outpath) {
		out = fopen(outpath, "w");
		if (!out) {
			fprintf(stderr, "cannot open %s\n", outpath);
			return 1;
		}
	}

	emit_json(out, uts.release, uts.machine, ent, upd, magic, log2v);

	if (out != stdout)
		fclose(out);
	else
		fprintf(stderr, "bench_core: entropy=%.2f ns update=%.2f ns "
			"magic=%.2f ns log2=%.2f ns\n", ent, upd, magic, log2v);

	(void)g_sink;
	return 0;
}
