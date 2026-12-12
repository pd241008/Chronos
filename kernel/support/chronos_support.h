#ifndef __CHRONOS_SUPPORT_H__
#define __CHRONOS_SUPPORT_H__

#include <linux/types.h>
#include <linux/bpf.h>

/*
 * Chronos kernel support layer.
 *
 * Stock Linux eBPF cannot read clean page-cache pre-images at vfs_write entry:
 * kprobes run in atomic RCU context, and the helpers this paper cites
 * (bpf_folio_lookup, bpf_copy_folio, bpf_disk_pread) do not exist in mainline.
 *
 * This layer registers a BPF kfunc, chronos_folio_lookup(), that translates an
 * (address_space, pgoff) into a page pointer the eBPF program can read via
 * bpf_probe_read_kernel. It must be built against the running kernel and
 * inserted before loading chronos_bpf.o. On a stock kernel without this module,
 * the extern helper declarations in chronos_bpf.c simply fail to resolve and
 * capture falls back to the current metadata-only behavior.
 */

/* Opaque handle type mirrored in Rust support crate. */
struct chronos_folio_ctx;

/* Look up the folio page backing (mapping, pgoff). Returns a page pointer or
 * NULL on miss. Safe to call from eBPF via bpf_kfunc_hook. */
void *chronos_folio_lookup(struct address_space *mapping, pgoff_t pgoff);

/* Copy up to len bytes from page at offset into dst. Returns bytes copied. */
long chronos_copy_folio(void *page, unsigned long offset, void *dst, unsigned long len);

/* kfunc hook name used by bpf_kfunc_hook_register. */
#define CHRONOS_KFUNC_NAME "chronos_folio_lookup"

#endif
