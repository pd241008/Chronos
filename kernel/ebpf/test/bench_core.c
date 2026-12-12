// Chronos — host microbenchmarks for the pure classification logic
// (fixed-point entropy, magic-byte delta, log2). Compiles on the host,
// independent of BPF headers, by including chronos_core.h.
//
// Emits machine-readable JSON so evaluation figures can be regenerated
// from measured data instead of hardcoded constants.
//
// Usage: bench_core [output.json]   (defaults to stdout)

#include <math.h>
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

static __u8 g_lut_buf[CHRONOS_ENTROPY_WINDOW];
static __u8 g_inter_buf[512];

static void bench_entropy_lut_64b(void)
{
	g_sink += (__u64)(__s32)chronos_compute_entropy_lut(g_lut_buf);
}

static double entropy_ieee754_64b(const __u8 *buf)
{
	int hist[256] = {0};
	double h = 0.0;
	for (int i = 0; i < 64; i++)
		hist[buf[i]]++;
	for (int i = 0; i < 256; i++) {
		if (hist[i] > 0) {
			double p = (double)hist[i] / 64.0;
			h -= p * log2(p);
		}
	}
	return h;
}

static void bench_entropy_ieee754_64b(void)
{
	g_sink += (__u64)(entropy_ieee754_64b(g_lut_buf) * 1024.0);
}

static void bench_strided_bimodal_512b(void)
{
	g_sink += (__u64)chronos_strided_bimodal(g_inter_buf, sizeof(g_inter_buf));
}

static double compute_max_lut_error(double *mean_err_out)
{
	__u8 sample[64];
	double max_err = 0.0;
	double sum_err = 0.0;
	uint64_t rng = 0x9e3779b97f4a7c15ULL;
	const int trials = 2000;

	for (int t = 0; t < trials; t++) {
		int mod = (t % 64) + 1;
		for (int i = 0; i < 64; i++) {
			rng ^= rng >> 12;
			rng ^= rng << 25;
			rng ^= rng >> 27;
			sample[i] = (__u8)((rng * 0x2545F4914F6CDD1DULL) % (uint64_t)mod);
		}
		double ref = entropy_ieee754_64b(sample);
		double lut = (double)chronos_compute_entropy_lut(sample) / (double)LOG2_SCALE;
		double err = fabs(ref - lut);
		if (err > max_err)
			max_err = err;
		sum_err += err;
	}
	*mean_err_out = sum_err / (double)trials;
	return max_err;
}

static void emit_json(FILE *out, const char *kernel, const char *machine,
		      double ent, double upd, double magic, double log2v,
		      double lut64, double fp64, double strided,
		      double max_lut_err, double mean_lut_err)
{
	fprintf(out,
		"{\n"
		"  \"benchmark\": \"classification\",\n"
		"  \"kernel\": \"%s\",\n"
		"  \"machine\": \"%s\",\n"
		"  \"iterations\": %d,\n"
		"  \"results\": {\n"
		"    \"entropy_compute_64B\":   {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"entropy_update_64B\":    {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"magic_delta_16B\":       {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"log2_fixed\":            {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"entropy_lut_64B\":       {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"entropy_ieee754_64B\":   {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f},\n"
		"    \"strided_bimodal_512B\":  {\"ns_per_op\": %.2f, \"ops_per_sec\": %.0f}\n"
		"  },\n"
		"  \"lut_accuracy_2000_trials\": {\n"
		"    \"max_abs_err_bits_per_byte\": %.6f,\n"
		"    \"mean_abs_err_bits_per_byte\": %.6f,\n"
		"    \"speedup_vs_ieee754\": %.2f\n"
		"  }\n"
		"}\n",
		kernel, machine, MEASURE_ITERS,
		ent, 1e9 / ent,
		upd, 1e9 / upd,
		magic, 1e9 / magic,
		log2v, 1e9 / log2v,
		lut64, 1e9 / lut64,
		fp64, 1e9 / fp64,
		strided, 1e9 / strided,
		max_lut_err, mean_lut_err, fp64 / lut64);
}

int main(int argc, char **argv)
{
	const char *outpath = argc > 1 ? argv[1] : NULL;
	struct utsname uts;
	FILE *out = stdout;
	double ent, upd, magic, log2v, lut64, fp64, strided;
	double max_lut_err = 0.0, mean_lut_err = 0.0;
	int i;

	/* Deterministic but high-entropy-looking window. */
	for (i = 0; i < CHRONOS_ENTROPY_WINDOW; i++) {
		g_data[i] = (__u8)((i * 37 + 11) & 0xff);
		g_lut_buf[i] = (__u8)((i * 41 + 17) & 0xff);
	}
	for (i = 0; i < 512; i++)
		g_inter_buf[i] = (i & 64) ? (__u8)((i * 29 + 7) & 0xff) : 'A';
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
	lut64 = bench_ns_per_op(bench_entropy_lut_64b, MEASURE_ITERS);
	fp64 = bench_ns_per_op(bench_entropy_ieee754_64b, MEASURE_ITERS);
	strided = bench_ns_per_op(bench_strided_bimodal_512b, MEASURE_ITERS);
	max_lut_err = compute_max_lut_error(&mean_lut_err);

	if (outpath) {
		out = fopen(outpath, "w");
		if (!out) {
			fprintf(stderr, "cannot open %s\n", outpath);
			return 1;
		}
	}

	emit_json(out, uts.release, uts.machine, ent, upd, magic, log2v,
		  lut64, fp64, strided, max_lut_err, mean_lut_err);

	if (out != stdout)
		fclose(out);
	else
		fprintf(stderr, "bench_core: entropy=%.2f ns lut64=%.2f ns "
			"ieee754=%.2f ns max_err=%.5f\n",
			ent, lut64, fp64, max_lut_err);

	(void)g_sink;
	return 0;
}
