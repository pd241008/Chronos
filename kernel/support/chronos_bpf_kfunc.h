#ifndef __CHRONOS_BPF_KFUNC_H__
#define __CHRONOS_BPF_KFUNC_H__

/*
 * eBPF-facing declarations for the Chronos folio kfunc support layer.
 *
 * To enable clean pre-image capture:
 *   1. Build + insert kernel/support/chronos_support.ko (registers the
 *      chronos_folio_lookup kfunc).
 *   2. Build chronos_bpf.c with -DCHRONOS_ENABLE_FOLIO_KFUNC.
 *
 * On a stock kernel without the support module, leave this undefined and
 * capture stays metadata-only (current behavior).
 */

#include <linux/bpf.h>
#include <linux/fs.h>

#ifdef CHRONOS_ENABLE_FOLIO_KFUNC

/* Declare the kfunc so the eBPF verifier resolves it by name at load time
 * (via the kfunc registered by chronos_support.ko). */
extern void *chronos_folio_lookup(struct address_space *mapping,
				  pgoff_t pgoff) __ksym;

/* In-path folio capture: returns a page pointer the caller can read with
 * bpf_probe_read_kernel() before folio_mark_dirty(). Returns NULL on miss. */
static inline void *chronos_get_clean_folio_kfunc(struct file *file,
						  pgoff_t pgoff)
{
	struct address_space *mapping = BPF_CORE_READ(file, f_mapping);
	if (!mapping)
		return NULL;
	return chronos_folio_lookup(mapping, pgoff);
}

#endif /* CHRONOS_ENABLE_FOLIO_KFUNC */

#endif /* __CHRONOS_BPF_KFUNC_H__ */
