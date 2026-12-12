#!/usr/bin/env bash
# Chronos reproducibility harness.
#
# Builds the prototype, runs the measurable benchmarks, writes JSON results
# under eval/results/, and regenerates figures from those results.
#
# It measures ONLY code paths that exist in this repository:
#   - classification logic (entropy / magic / log2)        [host C]
#   - eBPF interception + ringbuf descriptor delivery      [live kernel]
#   - BLAKE3 hash/verify, ringbuf decode, pwrite64 splice  [Go]
#
# It does NOT reproduce the paper's end-to-end containment numbers, because
# the eBPF layer currently captures descriptor metadata (not clean pre-image
# bytes) and does not implement restoration.
#
# Usage: sudo bash eval/run.sh        (root recommended for BPF attach)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS="$ROOT/eval/results"
BIN="$ROOT/eval/bin"
mkdir -p "$RESULTS" "$BIN"

echo "[eval] host: $(uname -a)"
if [ "$(id -u)" -ne 0 ]; then
  echo "[eval] WARNING: not running as root; eBPF benchmark may fail to attach." >&2
fi

if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  mkdir -p /sys/fs/bpf
  mount -t bpf none /sys/fs/bpf 2>/dev/null || true
fi
rm -f /sys/fs/bpf/chronos_ringbuf 2>/dev/null || true

{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname: $(uname -a)"
  echo "cpu: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //')"
  echo "clang: $(clang --version 2>/dev/null | head -1)"
  echo "go: $(go version 2>/dev/null)"
  echo "lean: $(lean --version 2>/dev/null)"
} > "$RESULTS/environment.txt" || true

echo "[eval] building kernel + benchmark binaries"
make -C "$ROOT/kernel/ebpf" all bench >/dev/null

echo "[eval] classification microbenchmark"
"$ROOT/kernel/ebpf/test/bench_core" "$RESULTS/classification.json"

echo "[eval] eBPF interception benchmark"
if "$ROOT/kernel/ebpf/test/bench_e2e" \
      "$ROOT/kernel/ebpf/chronos_bpf.o" "$RESULTS/interception.json"; then
  echo "[eval] interception benchmark complete"
else
  echo "[eval] WARNING: interception benchmark failed (no BPF privileges?)" >&2
fi

echo "[eval] userspace component benchmarks"
( cd "$ROOT/go" && go build -o "$BIN/chronosbench" ./cmd/chronosbench )
"$BIN/chronosbench" -out "$RESULTS/components.json"

echo "[eval] ransomware simulator (full + intermittent stride)"
SIM="$ROOT/eval/simulators"
( cd "$SIM" && go build -o "$BIN/chronos-sim" . )
"$BIN/chronos-sim" -dir "$RESULTS/sim-files" -files 24 -size 4096 -pattern full   -out "$RESULTS/simulator-full.json"   >/dev/null
"$BIN/chronos-sim" -dir "$RESULTS/sim-files" -files 24 -size 4096 -pattern stride -stride 4 -out "$RESULTS/simulator-stride.json" >/dev/null || \
  echo "[eval] WARNING: stride simulator run failed" >&2

echo "[eval] regenerating figures from measured results"
python3 "$ROOT/eval/figures/make_figures.py"

echo "[eval] done. Results in $RESULTS"
ls -1 "$RESULTS"
