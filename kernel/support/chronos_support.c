// SPDX-License-Identifier: GPL-2.0-only
// Chronos kernel support layer — folio pre-image capture for eBPF.
//
// This module registers a BPF kfunc, chronos_folio_lookup(), that lets an eBPF
// program translate (struct address_space *, pgoff) into a page pointer it can
// read with bpf_probe_read_kernel. It bridges the gap that stock Linux eBPF
// has no bpf_folio_lookup / bpf_copy_folio / bpf_disk_pread helpers.
//
// Build:
//   make -C kernel/support
// Insert before loading chronos_bpf.o:
//   insmod kernel/support/chronos_support.ko
//
// NOTE: kfunc registration (bpf_kfunc_hook_register) and its exact signature
// vary between kernel builds. The code below guards on the symbols being
// present; if they are not, the module still loads but exposes a /proc-based
// fallback instead of a kfunc. On a stock kernel without this module, the
// extern helper declarations in chronos_bpf.c fail to resolve and capture
// falls back to metadata-only behavior.

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/proc_fs.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/version.h>

#include "chronos_support.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Chronos");
MODULE_DESCRIPTION("Chronos folio pre-image capture support for eBPF");
MODULE_VERSION("0.1");

/* -------------------------------------------------------------------------- */
/* kfunc: chronos_folio_lookup                                                */
/* -------------------------------------------------------------------------- */

static void *chronos_folio_lookup(struct address_space *mapping, pgoff_t pgoff)
{
	struct folio *folio;

	if (!mapping)
		return NULL;

	folio = find_get_folio(mapping, pgoff);
	if (!folio)
		return NULL;

	/* Return the folio's virtual address so the eBPF caller can
	 * bpf_probe_read_kernel() the clean page contents before folio_mark_dirty().
	 * We drop our reference; the eBPF side must copy immediately. */
	folio_put(folio);
	return (void *)folio_address(folio);
}

/* -------------------------------------------------------------------------- */
/* kfunc registration                                                         */
/* -------------------------------------------------------------------------- */

/* bpf_kfunc_hook_register is GPL-only and its signature differs across kernels.
 * Guard compilation on the symbol existing in this build. */
#if defined(HAVE_BPF_KFUNC_HOOK_REGISTER) && \
    defined(__HAVE_BPF_KFUNC_HOOK_REGISTER__)
static int __init chronos_kfunc_register(void)
{
	int err;

	err = bpf_kfunc_hook_register(CHRONOS_KFUNC_NAME,
				      (bpf_kfunc_hook_func_t)chronos_folio_lookup,
				      NULL, 0);
	if (err) {
		pr_err("kfunc register failed: %d\n", err);
		return err;
	}
	pr_info("registered kfunc %s\n", CHRONOS_KFUNC_NAME);
	return 0;
}

static void __exit chronos_kfunc_unregister(void)
{
	bpf_kfunc_hook_unregister(CHRONOS_KFUNC_NAME);
	pr_info("unregistered kfunc %s\n", CHRONOS_KFUNC_NAME);
}

module_init(chronos_kfunc_register);
module_exit(chronos_kfunc_unregister);

#else
/* Fallback: no kfunc support in this build; expose /proc/chronos_support
 * instead so userspace Rust can read folio data via process_vm_readv. */
static int chronos_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "chronos support: kfunc not available in this build\n");
	seq_printf(m, "use fallback userspace folio capture\n");
	return 0;
}

static int chronos_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, chronos_proc_show, NULL);
}

static const struct proc_ops chronos_proc_ops = {
	.proc_open    = chronos_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static struct proc_dir_entry *chronos_proc_entry;

static int __init chronos_fallback_init(void)
{
	chronos_proc_entry = proc_create("chronos_support", 0444, NULL,
					 &chronos_proc_ops);
	if (!chronos_proc_entry)
		return -ENOMEM;
	pr_info("registered /proc/chronos_support fallback\n");
	return 0;
}

static void __exit chronos_fallback_exit(void)
{
	proc_remove(chronos_proc_entry);
}

module_init(chronos_fallback_init);
module_exit(chronos_fallback_exit);
#endif

/* -------------------------------------------------------------------------- */
/* chronos_copy_folio — exported for direct use where available              */
/* -------------------------------------------------------------------------- */

	long chronos_copy_folio(void *page, unsigned long offset,
			void *dst, unsigned long len)
{
	if (!page || !dst)
		return -EINVAL;
	if (offset >= PAGE_SIZE)
		return -EINVAL;
	if (offset + len > PAGE_SIZE)
		len = PAGE_SIZE - offset;
	if (len == 0)
		return 0;

	memcpy(dst, (char *)page + offset, len);
	return len;
}
EXPORT_SYMBOL_GPL(chronos_copy_folio);
