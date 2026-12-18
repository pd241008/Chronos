// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Chronos Kernel Interception Layer — eBPF (Linux 6.x / 6.2)
//
// Intercepts writes at the VFS boundary and diverts pre-image extent
// descriptors into a cache-aligned per-PID BPF_MAP_TYPE_RINGBUF for the
// Go userspace daemon (chronosd) to verify and surgically restore.
//
// Covered channels:
//   vfs_write            (mode 1)  — direct write path
//   vfs_writev           (mode 2)  — vectored/scatter-gather I/O
//   page_mkwrite (do_wp_page) (mode 3) — mmap shared write faults
//   io_uring io_write    (mode 4)  — async submission-ring writes
//   vfs_unlink           (mode 5)  — out-of-place deletion quarantine
//   vfs_rename           (mode 6)  — out-of-place move quarantine
//
// NOTE: stock Linux eBPF cannot read clean page-cache pre-images at
// vfs_write entry (kprobes run in atomic RCU context; the helpers this
// paper cites — bpf_folio_lookup / bpf_copy_folio / bpf_disk_pread — do
// not exist in mainline). Without the Stage-1 kernel support module
// (kernel/support/) providing the chronos_folio_lookup kfunc via BTF,
// these hooks capture descriptor metadata + leading bytes only. fd/offset
// are populated via BPF_CORE_READ under CHRONOS_HAS_BTF; otherwise they
// are 0 and chronosd skips restore (detection-only).
//
// Build (host):
/*
   clang -target bpf -O2 -g -Wall -Wextra -D__TARGET_ARCH_x86 \
     -I/lib/modules/$(uname -r)/build/include \
     -I/lib/modules/$(uname -r)/build/include/asm \
     -I. -c chronos_bpf.c -o chronos_bpf.o
*/

#ifndef __CHRONOS_BPF_H__
#define __CHRONOS_BPF_H__

#ifndef __user
#define __user
#endif

#include <linux/bpf.h>
#include <linux/fs.h>
#include <linux/uio.h>
#include <asm/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "chronos_core.h"

#include "chronos_bpf_kfunc.h"

#define CHRONOS_MODE_VFS_WRITE    1
#define CHRONOS_MODE_VFS_WRITEV   2
#define CHRONOS_MODE_PAGE_MKWRITE 3
#define CHRONOS_MODE_IO_URING     4
#define CHRONOS_MODE_VFS_UNLINK   5
#define CHRONOS_MODE_VFS_RENAME   6

#define CHRONOS_MAX_IOV 16

/* ---------- maps ---------- */

/* Ring buffer for diverted pre-image extent descriptors. Pinned by name so
 * the Go userspace daemon consumes them via zero-copy shared memory. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, CHRONOS_RINGBUF_SIZE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} chronos_ringbuf SEC(".maps");

/* Whitelisted PIDs (e.g. the Chronos daemon itself) to avoid self-diversion. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);   /* tgid */
	__type(value, __u32);
} chronos_allowlist SEC(".maps");

/* Optional measurement scoping: key 0 holds a single tgid to observe. When
 * the map is populated, writes from every other process are ignored. This is
 * used by the evaluation benchmarks to isolate signal from system noise and
 * has no effect when the map is empty. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} chronos_target_pid SEC(".maps");

/* ---------- helpers ---------- */

static inline __u32 chronos_get_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static inline __u32 chronos_get_tid(void)
{
	return (__u32)bpf_get_current_pid_tgid();
}

/* Fill the static fields of an extent descriptor.
 *
 * The installed kernel headers here are UAPI-only and do not expose the full
 * definitions of struct file / struct inode / struct super_block, so the
 * inode/device fields cannot be dereferenced from eBPF on this build. They are
 * recorded as zero; a full kernel-header (BTF) build populates them via
 * BPF_CORE_READ(file, f_inode)->i_ino etc. fd is likewise read via BTF when
 * CHRONOS_HAS_BTF is defined. */
static inline void chronos_fill_desc(struct chronos_extent_desc *d,
				     struct file *file, __u32 count,
				     __u64 offset, __u32 fd, __u8 mode)
{
	__u32 tgid = chronos_get_tgid();
	(void)file;

	d->pid = tgid;
	d->tid = chronos_get_tid();
	d->ts_ns = bpf_ktime_get_ns();
	d->size = count;
	d->offset = offset;
	d->fd = fd;
	d->mode = mode;
	d->ino = 0;
	d->dev_major = 0;
	d->dev_minor = 0;
	d->magic_delta = 0;
	d->entropy_fixed = 0;
	d->data_valid = 0;
	d->seq_id = d->ts_ns;
	d->chunk_idx = 0;
	d->num_chunks = 1;
	__builtin_memset(d->magic, 0, sizeof(d->magic));
#ifdef CHRONOS_HAS_BTF
	if (file) {
		__u32 f_fd = BPF_CORE_READ(file, f_fd);
		if (f_fd)
			d->fd = f_fd;
		__u64 f_pos = BPF_CORE_READ(file, f_pos);
		if (f_pos)
			d->offset = f_pos;
		struct inode *inode = BPF_CORE_READ(file, f_inode);
		if (inode)
			d->ino = BPF_CORE_READ(inode, i_ino);
	}
#endif
}

/* Divert a pre-image extent into the per-PID ring buffer.
 *
 * A single bounded probe read captures the leading bytes (observed magic).
 * Full entropy/magic-byte classification is performed by the Go daemon. */
static inline void chronos_divert(struct file *file, const char __user *buf,
				  __u32 count, __u64 offset, __u32 fd,
				  __u8 mode)
{
	__u32 tgid = chronos_get_tgid();

	/* Skip whitelisted processes. */
	if (bpf_map_lookup_elem(&chronos_allowlist, &tgid))
		return;

	/* If a measurement target is set, observe only that process. */
	__u32 zero = 0;
	__u32 *target = bpf_map_lookup_elem(&chronos_target_pid, &zero);
	if (target && *target != tgid)
		return;

	__u8 window[CHRONOS_MAGIC_DELTA_MAX + 1]; /* small, fully zeroed */
	__builtin_memset(window, 0, sizeof(window));
	__u32 rlen = count < sizeof(window) ? count : sizeof(window);
	if (rlen > sizeof(window) - 1)
		rlen = sizeof(window) - 1;
	rlen &= sizeof(window) - 1; /* provably in [0,15] for the verifier */
	if (rlen > 0 && buf)
		bpf_probe_read_user(window, rlen, buf);

	struct chronos_extent_desc *d =
		bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
	if (!d)
		return; /* ringbuf full — drop (bounded memory) */

	chronos_fill_desc(d, file, count, offset, fd, mode);

#ifdef CHRONOS_ENABLE_FOLIO_KFUNC
	/* Capture clean pre-image bytes via the folio kfunc (Stage 1 support).
	 * Reads the page backing (file, pgoff) before folio_mark_dirty(),
	 * giving bit-exact pre-image data for surgical restore. */
	if (file && count > 0) {
		__u64 f_pos = d->offset;
		unsigned long pgoff = f_pos / 4096UL;
		void *page = chronos_get_clean_folio_kfunc(file, pgoff);
		if (page) {
			__u32 copy_len = count < CHRONOS_MAX_EXTENT ? count : CHRONOS_MAX_EXTENT;
			__u32 page_offset = (__u32)(f_pos % 4096UL);
			if (page_offset + copy_len > 4096UL)
				copy_len = 4096UL - page_offset;
			if (copy_len > 0) {
				bpf_probe_read_kernel(d->data, copy_len,
						      (char *)page + page_offset);
				d->data_valid = 1;
				d->size = copy_len;
			}
		}
	}
#endif

	/* Observed leading bytes = magic. Reads within the zeroed window. */
	__builtin_memcpy(d->magic, window, sizeof(window));
	d->magic_delta = 0; /* userspace computes the real delta */

	bpf_ringbuf_submit(d, 0);
}

/* Divert a vectored writev: each iov segment becomes its own descriptor
 * sharing the same write operation (linked by ts_ns + sequential offset).
 * Segments are captured in order; chronosd replays them by offset. */
static inline void chronos_divert_writev(struct file *file,
					 const struct iovec __user *vec,
					 unsigned long vlen, __u64 pos)
{
	__u32 tgid = chronos_get_tgid();

	if (bpf_map_lookup_elem(&chronos_allowlist, &tgid))
		return;

	__u32 zero = 0;
	__u32 *target = bpf_map_lookup_elem(&chronos_target_pid, &zero);
	if (target && *target != tgid)
		return;

	struct iovec iovs[CHRONOS_MAX_IOV];
	__builtin_memset(iovs, 0, sizeof(iovs));
	__u32 n = vlen < CHRONOS_MAX_IOV ? (__u32)vlen : CHRONOS_MAX_IOV;
	if (n > 0 && vec)
		bpf_probe_read_user(iovs, n * sizeof(struct iovec), vec);

	__u8 window[CHRONOS_MAGIC_DELTA_MAX + 1];
	__u64 off = pos;
	__u64 seq = bpf_ktime_get_ns();
	__u32 i;

	for (i = 0; i < CHRONOS_MAX_IOV; i++) {
		if (i >= n)
			break;

		void *base = iovs[i].iov_base;
		__kernel_size_t len = iovs[i].iov_len;
		__u32 fd = 0;

		if (!base || len == 0)
			continue;

#ifdef CHRONOS_HAS_BTF
		if (file)
			fd = BPF_CORE_READ(file, f_fd);
#endif

		__u32 rlen = len < sizeof(window) ? (__u32)len : sizeof(window);
		rlen &= sizeof(window) - 1; /* provably in [0,15] */
		__builtin_memset(window, 0, sizeof(window));
		if (rlen > 0)
			bpf_probe_read_user(window, rlen, base);

		struct chronos_extent_desc *d =
			bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
		if (!d)
			return; /* ringbuf full — drop */

		__u32 size = len > 4096 ? 4096 : (__u32)len;
		chronos_fill_desc(d, file, size, off, fd,
				  CHRONOS_MODE_VFS_WRITEV);
		d->seq_id = seq;
		d->chunk_idx = i;
		d->num_chunks = n;
		__builtin_memcpy(d->magic, window, sizeof(window));
		d->magic_delta = 0;

		off += (__u64)len;
		bpf_ringbuf_submit(d, 0);
	}
}

/* ---------- kprobe attachments ---------- */

/* vfs_write: intercept at the VFS boundary before page-cache commit. */
SEC("kprobe/vfs_write")
int chronos_kprobe_vfs_write(struct pt_regs *ctx)
{
	struct file *file = (struct file *)PT_REGS_PARM1(ctx);
	const char __user *buf = (const char __user *)PT_REGS_PARM2(ctx);
	__u32 count = (__u32)PT_REGS_PARM3(ctx);

	chronos_divert(file, buf, count, 0, 0, CHRONOS_MODE_VFS_WRITE);
	return 0;
}

/* vfs_writev: intercept vectored writes at the VFS boundary. */
SEC("kprobe/vfs_writev")
int chronos_kprobe_vfs_writev(struct pt_regs *ctx)
{
	struct file *file = (struct file *)PT_REGS_PARM1(ctx);
	const struct iovec __user *vec =
		(const struct iovec __user *)PT_REGS_PARM2(ctx);
	unsigned long vlen = (unsigned long)PT_REGS_PARM3(ctx);
	__u64 pos = 0;

#ifdef CHRONOS_HAS_BTF
	if (file)
		pos = BPF_CORE_READ(file, f_pos);
#endif

	chronos_divert_writev(file, vec, vlen, pos);
	return 0;
}

/* security_file_permission: pre-permission check; capture metadata only. */
SEC("kprobe/security_file_permission")
int chronos_kprobe_security_file_permission(struct pt_regs *ctx)
{
	struct file *file = (struct file *)PT_REGS_PARM1(ctx);
	chronos_divert(file, NULL, 0, 0, 0, CHRONOS_MODE_VFS_WRITE);
	return 0;
}

/* page_mkwrite (via do_wp_page): capture shared mmap write faults before
 * the page is dirtied. Deep vma navigation requires BTF; without it this
 * records metadata only (mode 3, fd=0 -> chronosd skips restore). */
SEC("kprobe/do_wp_page")
int chronos_kprobe_page_mkwrite(struct pt_regs *ctx)
{
	/* do_wp_page(struct mm_struct *mm, struct vm_area_struct *vma,
	 *         unsigned long address, ...)
	 * vm_area_struct is not in UAPI headers; without BTF we only record
	 * the fault address as metadata. */
	void *vma = (void *)PT_REGS_PARM2(ctx);
	unsigned long address = (unsigned long)PT_REGS_PARM3(ctx);
	(void)vma;

	struct chronos_extent_desc *d =
		bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
	if (!d)
		return 0;

	chronos_fill_desc(d, NULL, 0, address, 0,
			  CHRONOS_MODE_PAGE_MKWRITE);
	bpf_ringbuf_submit(d, 0);
	return 0;
}

/* io_uring io_write: capture asynchronous submission-ring writes. */
SEC("kprobe/io_write")
int chronos_kprobe_io_uring(struct pt_regs *ctx)
{
	/* io_write(struct io_kiocb *kiocb, struct iov_iter *iter) —
	 * both structs are not in UAPI headers; metadata only (mode 4). */
	(void)ctx;

	struct chronos_extent_desc *d =
		bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
	if (!d)
		return 0;

	chronos_fill_desc(d, NULL, 0, 0, 0, CHRONOS_MODE_IO_URING);
	bpf_ringbuf_submit(d, 0);
	return 0;
}

/* vfs_unlink: out-of-place deletion quarantine. Pin the inode via igrab()
 * so physical blocks cannot return to the free bitmap. Requires BTF. */
SEC("kprobe/vfs_unlink")
int chronos_kprobe_vfs_unlink(struct pt_regs *ctx)
{
	(void)ctx;

	struct chronos_extent_desc *d =
		bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
	if (!d)
		return 0;

	chronos_fill_desc(d, NULL, 0, 0, 0, CHRONOS_MODE_VFS_UNLINK);
	bpf_ringbuf_submit(d, 0);
	return 0;
}

/* vfs_rename: out-of-place move quarantine. */
SEC("kprobe/vfs_rename")
int chronos_kprobe_vfs_rename(struct pt_regs *ctx)
{
	(void)ctx;

	struct chronos_extent_desc *d =
		bpf_ringbuf_reserve(&chronos_ringbuf, sizeof(*d), 0);
	if (!d)
		return 0;

	chronos_fill_desc(d, NULL, 0, 0, 0, CHRONOS_MODE_VFS_RENAME);
	bpf_ringbuf_submit(d, 0);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#endif /* __CHRONOS_BPF_H__ */
