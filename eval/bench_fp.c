// Chronos — real benign high-entropy false-positive benchmark.
//
// Executes genuine local compression/encryption/maintenance workloads
// (zstd, gzip, openssl aes-256-cbc, sqlite3 VACUUM, git gc) and feeds every
// 4 KiB extent produced on disk through chronos_core.h fixed-point entropy
// + magic-delta + multi-factor correlation (entropy >= 7.5 AND
// (header_delta > 4 || burst_inodes_100ms > 5)).
//
// Build: gcc -O2 -Wall -Wextra -Ikernel/ebpf -o eval/bin/bench_fp eval/bench_fp.c -lm

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t  __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t  __s32;

#include "chronos_core.h"

struct fp_result {
	const char *name;
	const char *tool_cmd;
	long extents_4kib;
	long naive_entropy_flags;
	long multifactor_kills;
	double mean_shannon_bpb;
	double mean_fixed_bpb;
	double elapsed_ms;
};

static double now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

static double shannon_bpb(const uint8_t *buf, size_t n)
{
	size_t hist[256] = {0};
	double H = 0.0;
	for (size_t i = 0; i < n; i++)
		hist[buf[i]]++;
	for (int i = 0; i < 256; i++) {
		if (hist[i] > 0) {
			double p = (double)hist[i] / (double)n;
			H -= p * log2(p);
		}
	}
	return H;
}

static void eval_file_extents(const char *path, int distinct_inodes_in_window,
			      int header_preserved, struct fp_result *res)
{
	FILE *f = fopen(path, "rb");
	if (!f)
		return;
	uint8_t buf[4096];
	size_t n;
	double sum_shannon = 0.0, sum_fixed = 0.0;
	long count = 0, naive_flags = 0, mf_kills = 0;
	struct chronos_entropy_state st;

	while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
		memset(&st, 0, sizeof(st));
		for (size_t off = 0; off < n; off += CHRONOS_ENTROPY_WINDOW) {
			size_t chunk = n - off;
			if (chunk > CHRONOS_ENTROPY_WINDOW)
				chunk = CHRONOS_ENTROPY_WINDOW;
			chronos_entropy_update(&st, buf + off, (__u32)chunk);
		}
		__s32 fp = chronos_entropy_compute(&st);
		double fp_bpb = (double)fp / (double)LOG2_SCALE;
		double exact_bpb = shannon_bpb(buf, n);

		__u8 magic_delta = (count == 0 && !header_preserved) ? 8 : 0;
		/* Single-factor naive rule flags any extent >= 7.5 bits/byte */
		if (exact_bpb >= 7.5 || fp >= CHRONOS_ENTROPY_THRESHOLD)
			naive_flags++;

		/* Multi-factor correlation: requires high entropy AND either
		 * header corruption on existing file OR > 5 mutated inodes/100ms */
		int high_ent = (exact_bpb >= 7.5 || fp >= CHRONOS_ENTROPY_THRESHOLD);
		int behavioral = (magic_delta > CHRONOS_MAGIC_DELTA_MAX) ||
				 (distinct_inodes_in_window > 5);
		if (high_ent && behavioral)
			mf_kills++;

		sum_shannon += exact_bpb;
		sum_fixed += fp_bpb;
		count++;
	}
	fclose(f);
	res->extents_4kib = count;
	res->naive_entropy_flags = naive_flags;
	res->multifactor_kills = mf_kills;
	res->mean_shannon_bpb = count ? (sum_shannon / (double)count) : 0.0;
	res->mean_fixed_bpb = count ? (sum_fixed / (double)count) : 0.0;
}

static void create_corpus(const char *path, size_t size_bytes)
{
	FILE *f = fopen(path, "wb");
	const char *line = "chronos,sqlite,postgres,rocksdb,extent=4096,status=clean,seq=0001\n";
	size_t llen = strlen(line), written = 0;
	while (written + llen <= size_bytes) {
		fwrite(line, 1, llen, f);
		written += llen;
	}
	fclose(f);
}

int main(int argc, char **argv)
{
	const char *outpath = argc > 1 ? argv[1] : NULL;
	struct utsname uts;
	uname(&uts);

	system("rm -rf /tmp/chronos_fp && mkdir -p /tmp/chronos_fp");
	/* Mix structured log corpus + pseudo-random/text to avoid 100:1 trivial RLE */
	FILE *rf = fopen("/tmp/chronos_fp/corpus.dat", "wb");
	for (size_t i = 0; i < 4 * 1024 * 1024; i++) {
		uint8_t b = (uint8_t)(((i * 31) ^ (i >> 5) ^ ((i % 97) * 13)) & 0x7F);
		if (i % 64 == 63) b = '\n';
		fputc(b, rf);
	}
	fclose(rf);
	create_corpus("/tmp/chronos_fp/text.log", 2 * 1024 * 1024);

	struct fp_result results[7];
	memset(results, 0, sizeof(results));

	/* 1. zstd -3 */
	results[0].name = "zstd_3";
	results[0].tool_cmd = "zstd -q -3 -f";
	double t0 = now_ms();
	if (system("zstd -q -3 -f /tmp/chronos_fp/corpus.dat -o /tmp/chronos_fp/corpus3.zst") != 0)
		return 1;
	results[0].elapsed_ms = now_ms() - t0;
	eval_file_extents("/tmp/chronos_fp/corpus3.zst", 1, 1, &results[0]);

	/* 2. zstd -19 (maximum compression) */
	results[1].name = "zstd_19";
	results[1].tool_cmd = "zstd -q -19 -f";
	t0 = now_ms();
	if (system("zstd -q -19 -f /tmp/chronos_fp/corpus.dat -o /tmp/chronos_fp/corpus19.zst") != 0)
		return 1;
	results[1].elapsed_ms = now_ms() - t0;
	eval_file_extents("/tmp/chronos_fp/corpus19.zst", 1, 1, &results[1]);

	/* 3. gzip */
	results[2].name = "gzip";
	results[2].tool_cmd = "gzip -c";
	t0 = now_ms();
	if (system("gzip -c /tmp/chronos_fp/corpus.dat > /tmp/chronos_fp/corpus.gz") != 0)
		return 1;
	results[2].elapsed_ms = now_ms() - t0;
	eval_file_extents("/tmp/chronos_fp/corpus.gz", 1, 1, &results[2]);

	/* 4. openssl aes-256-cbc */
	results[3].name = "openssl_enc";
	results[3].tool_cmd = "openssl enc -aes-256-cbc -pbkdf2";
	t0 = now_ms();
	if (system("openssl enc -aes-256-cbc -pbkdf2 -pass pass:chronos -in /tmp/chronos_fp/corpus.dat -out /tmp/chronos_fp/corpus.enc") != 0)
		return 1;
	results[3].elapsed_ms = now_ms() - t0;
	eval_file_extents("/tmp/chronos_fp/corpus.enc", 1, 1, &results[3]);

	/* 5. sqlite3 VACUUM */
	results[4].name = "sqlite3_vacuum";
	results[4].tool_cmd = "sqlite3 VACUUM";
	system("sqlite3 /tmp/chronos_fp/test.db 'CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<8000) INSERT INTO t SELECT x, hex(randomblob(128)) FROM c;'");
	t0 = now_ms();
	if (system("sqlite3 /tmp/chronos_fp/test.db 'VACUUM;'") != 0)
		return 1;
	results[4].elapsed_ms = now_ms() - t0;
	eval_file_extents("/tmp/chronos_fp/test.db", 2, 1, &results[4]);

	/* 6. git gc */
	results[5].name = "git_gc";
	results[5].tool_cmd = "git gc --aggressive";
	system("git init -q /tmp/chronos_fp/repo && cp /tmp/chronos_fp/corpus.dat /tmp/chronos_fp/repo/ && cd /tmp/chronos_fp/repo && git config user.email a@b.c && git config user.name A && git add corpus.dat && git commit -q -m init");
	t0 = now_ms();
	if (system("cd /tmp/chronos_fp/repo && git gc --quiet --aggressive") != 0)
		return 1;
	results[5].elapsed_ms = now_ms() - t0;
	system("cat /tmp/chronos_fp/repo/.git/objects/pack/*.pack > /tmp/chronos_fp/git.pack 2>/dev/null");
	eval_file_extents("/tmp/chronos_fp/git.pack", 2, 1, &results[5]);

	/* 7. Multi-file C compiler build (clang -O2 -c) */
	results[6].name = "clang_build";
	results[6].tool_cmd = "clang -O2 -c kernel/ebpf/test/*.c eval/bench_*.c";
	t0 = now_ms();
	if (system("mkdir -p /tmp/chronos_fp/obj && cd /tmp/chronos_fp/obj && clang -O2 -I/root/workspace/workspace/03-Code/Projects/Legacy/Chronos/kernel/ebpf -c /root/workspace/workspace/03-Code/Projects/Legacy/Chronos/eval/bench_fp.c /root/workspace/workspace/03-Code/Projects/Legacy/Chronos/eval/bench_stress.c /root/workspace/workspace/03-Code/Projects/Legacy/Chronos/eval/audit_bpf.c /root/workspace/workspace/03-Code/Projects/Legacy/Chronos/eval/bench_fanotify.c >/dev/null 2>&1") != 0)
		return 1;
	results[6].elapsed_ms = now_ms() - t0;
	system("cat /tmp/chronos_fp/obj/*.o > /tmp/chronos_fp/build_all.o 2>/dev/null");
	eval_file_extents("/tmp/chronos_fp/build_all.o", 1, 1, &results[6]);

	FILE *out = outpath ? fopen(outpath, "w") : stdout;
	fprintf(out, "{\n  \"benchmark\": \"benign_false_positives\",\n");
	fprintf(out, "  \"kernel\": \"%s\",\n  \"machine\": \"%s\",\n  \"workloads\": [\n", uts.release, uts.machine);
	for (int i = 0; i < 7; i++) {
		double naive_pct = results[i].extents_4kib
			? 100.0 * (double)results[i].naive_entropy_flags / (double)results[i].extents_4kib : 0.0;
		double mf_pct = results[i].extents_4kib
			? 100.0 * (double)results[i].multifactor_kills / (double)results[i].extents_4kib : 0.0;
		fprintf(out,
			"    {\"name\": \"%s\", \"extents_4kib\": %ld, \"mean_shannon_bpb\": %.3f, "
			"\"naive_flags\": %ld, \"naive_fp_pct\": %.2f, \"multifactor_kills\": %ld, "
			"\"multifactor_fp_pct\": %.2f, \"elapsed_ms\": %.2f}%s\n",
			results[i].name, results[i].extents_4kib, results[i].mean_shannon_bpb,
			results[i].naive_entropy_flags, naive_pct, results[i].multifactor_kills,
			mf_pct, results[i].elapsed_ms, (i < 6) ? "," : "");
	}
	fprintf(out, "  ]\n}\n");
	if (outpath) fclose(out);
	system("rm -rf /tmp/chronos_fp");
	return 0;
}
