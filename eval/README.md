# Chronos Evaluation Layer

Reproducible benchmarks for the parts of Chronos that are implemented in this
repository. Results are written as JSON and figures are regenerated **from
those measurements**, not from hardcoded constants.

> [!IMPORTANT]
> This harness measures only what the current prototype implements. It does
> **not** reproduce the paper's end-to-end containment numbers
> (418 µs, 3,850×, <1.4% p99, 100% containment), because the eBPF layer does
> not yet capture clean pre-image bytes — that requires the Stage-1 kernel
> support module (see `kernel/support/README.md`).

## Layout

```
eval/
├── run.sh                 # one-command harness
├── figures/make_figures.py# reads results JSON -> PDFs + summary
├── results/               # generated JSON, figures, environment.txt
├── simulators/            # ransomware simulator (full + intermittent stride)
├── tpcc/                  # (placeholder) PostgreSQL TPC-C harness
└── ycsb/                  # (placeholder) RocksDB YCSB harness
```

## Reproduce

```bash
# From the repo root (root recommended so kprobes can attach):
sudo make eval
# or:
sudo bash eval/run.sh
```

This builds and runs four benchmark groups:

| Benchmark | Binary | Measures | Root needed? |
|---|---|---|---|
| Classification | `kernel/ebpf/test/bench_core` | entropy compute/update, magic delta, log2 (ns/op) | No |
| Interception | `kernel/ebpf/test/bench_e2e` | pwrite64 latency baseline vs attached; probe→ringbuf delivery | Yes (kprobe) |
| Components | `go/cmd/chronosbench` | BLAKE3 hash/verify, ringbuf decode, `pidfd`+`pwrite64` splice | No |
| Simulator | `eval/simulators/chronos-sim` | full-file + intermittent-stride encryption workload | No |

Then `eval/figures/make_figures.py` writes:

- `results/measured_summary.json` — machine-readable rollup
- `results/figures/fig_components.pdf`
- `results/figures/fig_interception.pdf`
- `results/figures/fig_simulator.pdf`

Example measured output on this host (WSL2, Linux 6.18, Xeon i9-13900H):

```
classification: entropy_compute_64B=40ns  magic_delta_16B=3ns  log2=7ns
interception:   baseline_p99=29.6µs  chronos_p99=67.6µs  (+128% p99 overhead)
                probe->ringbuf delivery p99=71.8µs, 1000/1000 captured
components:     blake3_hash_4KiB=127µs  splice_pwrite_4KiB=1.59ms
simulator:      full=86.5MiB/s p50=19µs  stride(S=4)=39MiB/s p50=75µs
```

## Requirements

- Linux 6.x with BPF/kprobe access (bare metal or privileged VM; WSL2 works
  for the metadata prototype here).
- clang, libbpf headers/runtime, Go 1.22+, Python 3 with matplotlib.
- `eval/run.sh` records the environment (uname, CPU, toolchain) to
  `results/environment.txt`.

## What is genuinely implemented vs not

Implemented and tested (real syscalls, measured):
- eBPF kprobe interception of `vfs_write`, `vfs_writev`, `do_wp_page`
  (page_mkwrite), `io_uring io_write`, `vfs_unlink`, `vfs_rename` into a
  pinned per-PID ring buffer (metadata descriptor).
- Race-free userspace restore: `pidfd_open`/`pidfd_getfd` to clone the target
  fd before `SIGKILL` of the process tree, then `pwrite64`+`fdatasync` splice
  of the pre-image, verified bit-exact in `go/splicing` tests.
- BLAKE3 hashing/verification, ring-buffer decode, fixed-point entropy,
  magic-delta, log2 classification.
- Ransomware simulator (full-file and intermittent-stride encryption) with
  measured per-file latency and throughput.

Not implemented in stock eBPF (remaining gap; requires Stage-1 kernel support):
- Clean 4 KiB pre-image capture at `vfs_write` entry. The paper's
  `bpf_folio_lookup` / `bpf_copy_folio` / `bpf_disk_pread` helpers do not
  exist in mainline Linux, and reading page-cache data from a kprobe requires
  a page virtual address (vmemmap/kmap) that kprobes cannot safely compute.
  This is why end-to-end containment (capture → verify → restore → 418 µs)
  cannot be reproduced from this code.
- With BTF (Stage 1), `fd`/`offset`/`ino` will be populated via
  `BPF_CORE_READ` and restore will become end-to-end; until then the new
  channels are detection-only (chronosd logs them, never kills/splices with
  fd=0).

## Placeholder workloads (not runnable here)

`eval/tpcc/` and `eval/ycsb/` are empty placeholders. Real PostgreSQL TPC-C
and RocksDB YCSB numbers require bare-metal PostgreSQL/RocksDB installations
that are not present in this environment (no `pg_ctl`, `psql`, `db_bench`,
or `rocksdb`). They are documented here so the harness can be extended on the
target VM; until then the paper's database-overhead claims (<1.4% p99, 1.02×
WAF) remain unverified targets.

## Notes on measured vs claimed numbers

The measured interception overhead (+128% p99 here) and BLAKE3 throughput
(~0.03–0.09 GiB/s here) do **not** match the paper's claimed targets
(<1.4% p99, 3.4 GiB/s). This is expected: the current eBPF layer captures
metadata only and the BLAKE3 implementation is unvalidated. These gaps close
only after Stage-1 kernel pre-image capture and a proper bare-metal
measurement rig. Until then, treat the paper's headline numbers as targets,
not results.

