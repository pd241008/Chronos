#!/usr/bin/env bash
# Chronos full test suite — run all test tiers in order.
#
# Intended for the target VM (Ubuntu 22.04, Linux 6.2+, full kernel headers).
# Run as root (eBPF attach requires CAP_BPF/CAP_PERFMON).
#
#   sudo bash scripts/run_full_test_suite.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAIL=0

echo "============================================================"
echo "Chronos full test suite"
echo "Root: $ROOT"
echo "Host: $(uname -a)"
echo "============================================================"

# ------------------------------------------------------------------
# Prerequisites
# ------------------------------------------------------------------
echo
echo "[1/7] Checking prerequisites..."
for cmd in clang go make bpftool mount; do
  if ! command -v "$cmd" &>/dev/null; then
    echo "  MISSING: $cmd  (install via scripts/setup.sh)"
    FAIL=1
  else
    echo "  OK: $cmd"
  fi
done
if [ "$FAIL" -ne 0 ]; then
  echo "  Aborting: install missing tools first."
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "  WARNING: not root — eBPF attach tests may fail."
fi

# Mount BPF filesystem if needed
if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  mkdir -p /sys/fs/bpf
  mount -t bpf none /sys/fs/bpf 2>/dev/null || true
fi
rm -f /sys/fs/bpf/chronos_ringbuf 2>/dev/null || true

# ------------------------------------------------------------------
# 2. Kernel eBPF object build (default + folio kfunc)
# ------------------------------------------------------------------
echo
echo "[2/7] Building kernel eBPF object (default + folio kconfig)..."
make -C "$ROOT/kernel/ebpf" clean
make -C "$ROOT/kernel/ebpf" all
echo "  default build: OK"

make -C "$ROOT/kernel/ebpf" clean
CFLAGS_EXTRA="-DCHRONOS_ENABLE_FOLIO_KFUNC" make -C "$ROOT/kernel/ebpf" all
echo "  folio-kfunc build: OK"

# Restore default build for tests
make -C "$ROOT/kernel/ebpf" clean
make -C "$ROOT/kernel/ebpf" all

# ------------------------------------------------------------------
# 3. Kernel test tiers
# ------------------------------------------------------------------
echo
echo "[3/7] Kernel unit test (pure classification logic)..."
make -C "$ROOT/kernel/ebpf" test/unit
"$ROOT/kernel/ebpf/test/unit"
echo "  unit: PASS"

echo
echo "[4/7] Kernel integration test (libbpf load + map verify)..."
make -C "$ROOT/kernel/ebpf" test/integration
"$ROOT/kernel/ebpf/test/integration" "$ROOT/kernel/ebpf/chronos_bpf.o"
echo "  integration: PASS"

echo
echo "[5/7] Kernel systems test (kprobe attach + teardown)..."
make -C "$ROOT/kernel/ebpf" test/systems
"$ROOT/kernel/ebpf/test/systems" "$ROOT/kernel/ebpf/chronos_bpf.o"
echo "  systems: PASS"

echo
echo "[6/7] Kernel e2e test (write → ringbuf capture)..."
make -C "$ROOT/kernel/ebpf" test/e2e
"$ROOT/kernel/ebpf/test/e2e" "$ROOT/kernel/ebpf/chronos_bpf.o"
echo "  e2e: PASS"

# ------------------------------------------------------------------
# 7. Go test tier
# ------------------------------------------------------------------
echo
echo "[7/7] Go test tier (unit + integration + e2e)..."
(cd "$ROOT/go" && go vet ./... && go test ./... -count=1)
echo "  go: PASS"

# ------------------------------------------------------------------
# Optional: Lean 4 formal verification
# ------------------------------------------------------------------
echo
if command -v lean &>/dev/null && [ -f "$ROOT/lean/Chronos/lakefile.toml" ]; then
  echo "[8/8] Lean 4 formal verification..."
  (cd "$ROOT/lean/Chronos" && lean build)
  echo "  lean: PASS"
else
  echo "[8/8] Lean 4 not installed — skipping formal verification."
  echo "      Install via scripts/setup.sh if you want to re-verify."
fi

# ------------------------------------------------------------------
# Done
# ------------------------------------------------------------------
echo
echo "============================================================"
echo "All test tiers PASSED."
echo "============================================================"
echo
echo "Next steps (if you have the folio support module):"
echo "  make -C kernel/support          # build chronos_support.ko"
echo "  sudo insmod kernel/support/chronos_support.ko"
echo "  make -C kernel/ebpf clean && CFLAGS_EXTRA=\"-DCHRONOS_ENABLE_FOLIO_KFUNC\" make -C kernel/ebpf all"
echo "  sudo bash eval/run.sh           # run measurable benchmarks"
echo "============================================================"
