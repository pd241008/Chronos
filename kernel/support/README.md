# Chronos kernel support layer — folio pre-image capture

This is the **C half** of the C/Rust hybrid support layer that bridges the
current userspace eBPF layer with real clean pre-image capture.

## The problem

Stock Linux eBPF cannot read clean page-cache pages at `vfs_write` entry:
kprobes run in atomic RCU context, and the helpers the paper cites
(`bpf_folio_lookup`, `bpf_copy_folio`, `bpf_disk_pread`) **do not exist in
mainline Linux**. Without them, `chronos_bpf.c` can only divert metadata (5
bytes of the incoming ciphertext) — it never sees clean pre-image bytes, so
bit-exact restoration is impossible.

## What this layer provides

`kernel/support/chronos_support.c` — a GPL kernel module that:

1. Registers a BPF kfunc, `chronos_folio_lookup(struct address_space *,
   pgoff_t) -> void *`, which translates an address_space + page offset into a
   page pointer via `find_get_folio()`/`folio_address()`. An eBPF program can
   then `bpf_probe_read_kernel()` that page to capture the clean pre-image.
2. Exports `chronos_copy_folio()` for direct module users.
3. Falls back to `/proc/chronos_support` when the kfunc registration symbols
   are unavailable in a particular kernel build.

`kernel/support/chronos_bpf_kfunc.h` — eBPF-facing declarations. Including it
in `chronos_bpf.c` with `-DCHRONOS_ENABLE_FOLIO_KFUNC` lets the verifier
resolve `chronos_folio_lookup` at load time.

`support/rust/` — the **Rust half**: a dependency-free userspace crate that
loads the eBPF object via libbpf FFI, consumes the ring buffer, and reads the
`/proc/chronos_support` fallback. It never fabricates `bpf_folio_lookup`; on a
stock kernel it degrades to metadata-only capture.

## Build & use

```bash
# Build the support module (requires a FULL kernel build tree, not just UAPI
# headers — /lib/modules/$(uname -r)/build must contain scripts/ and
# Module.symvers; WSL2/minimal header installs often lack these).
make support          # or: make -C kernel/support
sudo insmod kernel/support/chronos_support.ko

# Build the eBPF program with the kfunc enabled.
make -C kernel/ebpf CFLAGS_EXTRA="-DCHRONOS_ENABLE_FOLIO_KFUNC"

# Load chronos_bpf.o — the verifier resolves chronos_folio_lookup from the
# inserted kfunc module. Without the module, load fails on the unresolved
# extern and capture falls back to metadata-only.
```

## Status / honesty

- The Rust crate builds offline (no crates.io dependencies).
- The kernel module compiles against running-kernel headers but `kfunc`
  registration signatures vary across kernel builds; it is guarded and falls
  back to `/proc/chronos_support` when the symbol is absent.
- This layer is **opt-in**: the default `make`/`make test` path is unchanged
  and stays metadata-only. End-to-end containment numbers (418 µs, 3,850×)
  cannot be reproduced until the kfunc is integrated against a real kernel
  build.
