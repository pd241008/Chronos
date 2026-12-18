// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Chronos core classification logic — shared between the eBPF program and the
// host unit tests. Pure C (no BPF helpers) so it compiles for both targets.

#ifndef __CHRONOS_CORE_H__
#define __CHRONOS_CORE_H__

/* Integer types (__u8, __u32, __u64, __s32) are provided by linux/types.h
 * (pulled in via linux/bpf.h) when compiled for eBPF. Host unit tests define
 * them as uint8_t/uint32_t/uint64_t/int32_t before including this header. */

#define CHRONOS_ENTROPY_WINDOW    64              /* rolling sample bytes      */
#define CHRONOS_ENTROPY_THRESHOLD 7680            /* 7.5 bits/byte * 1024 fp   */
#define CHRONOS_MAGIC_DELTA_MAX   4               /* max magic mismatch        */
#define CHRONOS_RINGBUF_SIZE      (1 << 22)       /* 4 MiB per-PID ringbuf     */
#define CHRONOS_MAX_EXTENT        4096          /* max diverted extent bytes */
#define CHRONOS_CACHE_LINE        64
#define LOG2_SCALE                1024            /* fixed-point scale         */
#define MAX_SAMPLES               1024            /* decay threshold           */

struct __attribute__((aligned(CHRONOS_CACHE_LINE))) chronos_extent_desc {
	__u32  pid;
	__u32  tid;
	__u64  ts_ns;
	__u64  ino;
	__u64  size;
	__u64  offset;
	__u32  fd;
	__u32  dev_major;
	__u32  dev_minor;
	__u8   mode;
	__u8   pad0[3];
	__u8   magic[16];
	__u8   magic_delta;
	__u8   pad1[3];
	__s32  entropy_fixed;
	__u64  seq_id;
	__u32  chunk_idx;
	__u32  num_chunks;
	__u8   data_valid;   /* 1 when d->data[] holds clean pre-image bytes */
	__u8   data[CHRONOS_MAX_EXTENT];
};

/* Per-PID rolling entropy state (histogram lives in map memory in eBPF). */
struct chronos_entropy_state {
	__u32  byte_hist[256];  /* rolling byte frequency histogram      */
	__u64  total_count;     /* total bytes sampled                   */
	__u64  last_ts;         /* last update timestamp                 */
	__u32  win_pos;         /* position within rolling window        */
	__u8   win[CHRONOS_ENTROPY_WINDOW];
	__u8   pad[3];
};

/* Fixed-point floor(log2(n)) * LOG2_SCALE, n >= 1. Bounded loop. */
static inline __s32 chronos_log2_fixed(__u64 n)
{
	__s32 r = 0;
	if (n == 0)
		return 0;
	for (__u32 i = 0; i < 64; i++) {
		if (n <= 1)
			break;
		n >>= 1;
		r += LOG2_SCALE;
	}
	return r;
}

/* Compute a lightweight rolling entropy estimate (fixed-point *1024) over the
 * accumulated histogram stored in map memory.
 *
 * Uses distinct-byte count as a Shannon-entropy proxy: uniform/high-entropy
 * data (e.g. encryption) spreads across many byte values, while structured or
 * repeated data concentrates on few. distinct=256 -> 8192 (8 bits/byte);
 * distinct=240 -> 7680 (7.5 bits/byte, the suspicion threshold). This avoids
 * a per-byte log2 loop and keeps the eBPF instruction count tiny. */
static inline __s32 chronos_entropy_compute(struct chronos_entropy_state *st)
{
	__u64 total = st->total_count;
	__u32 distinct = 0;

	if (total == 0)
		return 0;

	for (__u32 i = 0; i < 256; i++)
		if (st->byte_hist[i])
			distinct++;

	/* distinct / 256 * 8 bits, fixed point *1024  ==  distinct * 32 */
	return (__s32)((__u64)distinct * 32);
}

/* Update rolling histogram with up to CHRONOS_ENTROPY_WINDOW new bytes.
 * The loop is bounded to a fixed 64 iterations so every stack read is at a
 * constant offset (verifier-safe). Bytes beyond `len` are skipped. */
static inline void chronos_entropy_update(struct chronos_entropy_state *st,
					  const __u8 *data, __u32 len)
{
	__u32 n = len < CHRONOS_ENTROPY_WINDOW ? len : CHRONOS_ENTROPY_WINDOW;
	for (__u32 i = 0; i < CHRONOS_ENTROPY_WINDOW; i++) {
		if (i < n) {
			st->byte_hist[data[i]]++;
			st->win[st->win_pos % CHRONOS_ENTROPY_WINDOW] = data[i];
			st->win_pos++;
			st->total_count++;
		}
	}
	if (st->total_count > MAX_SAMPLES) {
		for (__u32 i = 0; i < 256; i++)
			st->byte_hist[i] >>= 1;
		st->total_count >>= 1;
	}
}

/* Structural magic-byte delta: mismatch count between observed and expected
 * leading bytes. Returns count of differing bytes. */
static inline __u8 chronos_magic_delta(const __u8 *observed,
				       const __u8 *expected, __u32 n)
{
	__u8 d = 0;
	for (__u32 i = 0; i < n; i++) {
		if (observed[i] != expected[i])
			d++;
	}
	return d;
}

/* Precomputed deltas DELTA[c] = T(c+1) - T(c) for T(c) = round(16*c*log2(64/c))
 * on 64-byte sample windows. Telescoping sum computes exact Shannon entropy
 * fixed-point *1024 in [0, 6144] in one bounded 64-byte pass with zero div/log2. */
static const __s32 CHRONOS_ENTROPY_DELTA_LUT[64] = {
	 96,  64,  52,  44,  38,  34,  30,  26,  24,  20,  19,  17,  14,  13,  11,  10,
	  8,   7,   6,   4,   3,   2,   1,   0,  -1,  -1,  -3,  -4,  -4,  -5,  -6,  -7,
	 -7,  -9,  -8, -10, -10, -11, -11, -12, -13, -13, -13, -14, -15, -15, -16, -16,
	-17, -17, -18, -18, -18, -19, -20, -19, -21, -20, -21, -22, -21, -23, -22, -23
};

/* Compute exact fixed-point Shannon entropy (*1024) of a 64-byte window using
 * CHRONOS_ENTROPY_DELTA_LUT. Returns value in [0, 6144] (log2(64) = 6.000 b/B). */
static inline __s32 chronos_compute_entropy_lut(const __u8 *buf)
{
	__u8 hist[256];
	__s32 sum = 0;

	for (__u32 i = 0; i < 256; i++)
		hist[i] = 0;

	for (__u32 i = 0; i < CHRONOS_ENTROPY_WINDOW; i++) {
		__u8 b = buf[i];
		__u8 c = hist[b];
		hist[b] = c + 1;
		sum += CHRONOS_ENTROPY_DELTA_LUT[c & 63];
	}
	return sum;
}

/* Strided 16-byte stripe analysis for intermittent encryption (stride S >= 2):
 * inspects contiguous 16-byte stripes up to max_stripes and returns the maximum
 * local distinct-byte count alongside the count of ciphertext-like (>= 13
 * distinct bytes in 16B) vs low-entropy (<= 10 distinct) stripes, packed as
 * (bimodal_flag << 16) | max_distinct. */
static inline __u32 chronos_strided_distinct(const __u8 *buf, __u32 len,
					     __u32 stride_bytes)
{
	__u32 step = stride_bytes < 16 ? 16 : stride_bytes;
	__u32 max_d = 0;
	__u32 pos = 0;

	for (__u32 k = 0; k < 32; k++) {
		if (pos + 16 > len)
			break;
		__u8 seen[32];
		for (__u32 j = 0; j < 32; j++)
			seen[j] = 0;
		__u32 d = 0;
		for (__u32 j = 0; j < 16; j++) {
			__u8 v = buf[pos + j];
			__u8 mask = (__u8)(1U << (v & 7));
			__u8 idx = v >> 3;
			if ((seen[idx] & mask) == 0) {
				seen[idx] |= mask;
				d++;
			}
		}
		if (d > max_d)
			max_d = d;
		pos += step;
	}
	return max_d;
}

/* Detect bimodal alternating ciphertext/plaintext stripes across an extent
 * without prior knowledge of attacker stride S in {2, 4, 8, 16}. Returns 1 if
 * at least one 16B stripe has >= 14 distinct bytes while another has <= 10. */
static inline int chronos_strided_bimodal(const __u8 *buf, __u32 len)
{
	__u32 high = 0;
	__u32 low = 0;
	__u32 pos = 0;

	for (__u32 k = 0; k < 64; k++) {
		if (pos + 16 > len)
			break;
		__u8 seen[32];
		for (__u32 j = 0; j < 32; j++)
			seen[j] = 0;
		__u32 d = 0;
		for (__u32 j = 0; j < 16; j++) {
			__u8 v = buf[pos + j];
			__u8 mask = (__u8)(1U << (v & 7));
			__u8 idx = v >> 3;
			if ((seen[idx] & mask) == 0) {
				seen[idx] |= mask;
				d++;
			}
		}
		if (d >= 14)
			high++;
		else if (d <= 10)
			low++;
		pos += 16;
	}
	return (high >= 2 && low >= 2) ? 1 : 0;
}

/* Classify decision: suspect if entropy >= threshold OR magic_delta > max. */
static inline int chronos_is_suspect(__s32 entropy_fixed, __u8 magic_delta)
{
	return entropy_fixed >= CHRONOS_ENTROPY_THRESHOLD ||
	       magic_delta > CHRONOS_MAGIC_DELTA_MAX;
}

#endif /* __CHRONOS_CORE_H__ */
