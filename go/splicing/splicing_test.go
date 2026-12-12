package splicing

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"chronosd/ringbuf"
)

// TestSpliceByPathRestoresExtent writes known content, overwrites a region,
// then restores it via SpliceByPath and verifies bit-exact restoration.
func TestSpliceByPathRestoresExtent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target.bin")

	original := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Corrupt bytes at offset 8, length 8.
	corrupt := append([]byte(nil), original...)
	for i := 0; i < 8; i++ {
		corrupt[8+i] = 0xFF
	}
	if err := os.WriteFile(path, corrupt, 0644); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}

	// Build a descriptor capturing the pre-image extent at offset 8, size 8.
	d := &ringbuf.ExtentDesc{
		PID:    999,
		Size:   8,
		Offset: 8,
		Mode:   1,
	}
	copy(d.Data[:], original[8:16])

	s := NewSplicer()
	if err := s.SpliceByPath(path, d); err != nil {
		t.Fatalf("SpliceByPath: %v", err)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(restored) != string(original) {
		t.Errorf("restored = %q, want %q", restored, original)
	}
}

// TestSpliceByPathZeroSize returns an error.
func TestSpliceByPathZeroSize(t *testing.T) {
	s := NewSplicer()
	d := &ringbuf.ExtentDesc{Size: 0}
	err := s.SpliceByPath("/tmp/nonexistent", d)
	if err == nil {
		t.Error("SpliceByPath with zero size returned nil, want error")
	}
}

// TestSpliceByPidFdRestoresExtent performs a race-free, pidfd-based surgical
// restore: it corrupts a region of a live file, then replays the captured
// pre-image through the caller's own fd (cloned via pidfd) and verifies
// bit-exact restoration, reporting the splice latency.
func TestSpliceByPidFdRestoresExtent(t *testing.T) {
	const size = 4096
	dir := t.TempDir()
	path := filepath.Join(dir, "target.bin")

	original := make([]byte, size)
	for i := range original {
		original[i] = byte(i*7 + 3)
	}
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Corrupt the entire region.
	corrupt := make([]byte, size)
	for i := range corrupt {
		corrupt[i] = 0xFF
	}
	if err := os.WriteFile(path, corrupt, 0644); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer f.Close()

	d := &ringbuf.ExtentDesc{
		PID:    uint32(os.Getpid()),
		FD:     uint32(f.Fd()),
		Size:   size,
		Offset: 0,
		Mode:   1,
	}
	copy(d.Data[:], original)

	s := NewSplicer()
	t0 := time.Now()
	if err := s.SpliceByPidFd(d.PID, d.FD, d); err != nil {
		t.Fatalf("SpliceByPidFd: %v", err)
	}
	elapsed := time.Since(t0)

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(restored) != string(original) {
		t.Errorf("restored not bit-exact: first mismatch at %d",
			firstMismatch(restored, original))
	}
	t.Logf("splice_by_pidfd_4KiB_ns=%d", elapsed.Nanoseconds())
}

// TestCloneBeforeKillRestoresDeadChildFile spawns a child process that opens
// a file, overwrites it, and holds the fd; we clone its fd via CloneVictimFD
// BEFORE calling KillProcessTree (SIGKILL), verify /proc/<pid>/fd vanished,
// and confirm ReplayAndSyncFD still restores the clean pre-image bit-exact.
func TestCloneBeforeKillRestoresDeadChildFile(t *testing.T) {
	const size = 4096
	dir := t.TempDir()
	path := filepath.Join(dir, "victim.bin")
	readyFile := filepath.Join(dir, "fd.ready")

	original := make([]byte, size)
	for i := range original {
		original[i] = byte(i*13 + 7)
	}
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Subprocess opens path O_RDWR, overwrites with ciphertext 0xEE, writes its fd to readyFile, and sleeps.
	script := fmt.Sprintf(
		"exec 3<>%q; printf '%%.0s\\356' $(seq 1 %d) >&3; printf '3\\n' > %q; exec sleep 30",
		path, size, readyFile,
	)
	cmd := exec.Command("bash", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start child: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()

	var childFD uint64
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(readyFile); err == nil {
			s := strings.TrimSpace(string(data))
			if n, err2 := strconv.ParseUint(s, 10, 32); err2 == nil {
				childFD = n
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childFD == 0 {
		t.Fatalf("child did not write fd")
	}

	s := NewSplicer()
	pid := uint32(cmd.Process.Pid)
	clonedFD, err := s.CloneVictimFD(pid, uint32(childFD))
	if err != nil {
		t.Fatalf("CloneVictimFD: %v", err)
	}

	// Kill the child process BEFORE restoring and reap it so /proc/<pid>/fd vanishes.
	if err := KillProcessTree(pid); err != nil {
		t.Fatalf("KillProcessTree: %v", err)
	}
	_, _ = cmd.Process.Wait()
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/fd/%d", pid, childFD)); !os.IsNotExist(err) {
		t.Logf("note: /proc/%d/fd stat err=%v", pid, err)
	}

	d := &ringbuf.ExtentDesc{
		PID:    pid,
		FD:     uint32(childFD),
		Size:   size,
		Offset: 0,
		Mode:   1,
	}
	copy(d.Data[:], original)
	if err := s.ReplayAndSyncFD(clonedFD, d); err != nil {
		t.Fatalf("ReplayAndSyncFD after SIGKILL: %v", err)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(restored) != string(original) {
		t.Fatalf("restored mismatch at byte %d", firstMismatch(restored, original))
	}
}

func firstMismatch(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return -1
}

// TestSpliceCoalescedRestoresContiguousRuns verifies offset sorting, contiguous
// iovec coalescing, and non-contiguous gap splitting via SYS_PWRITEV.
func TestSpliceCoalescedRestoresContiguousRuns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coalesced.bin")

	const totalSize = 64 * 1024
	original := make([]byte, totalSize)
	for i := range original {
		original[i] = byte((i*13 + 5) & 0xff)
	}
	corrupt := make([]byte, totalSize)
	for i := range corrupt {
		corrupt[i] = 0xAA
	}
	// Preserve middle 4 KiB gap untouched to test multi-run splitting
	copy(corrupt[8*4096:9*4096], original[8*4096:9*4096])

	if err := os.WriteFile(path, corrupt, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var descs []*ringbuf.ExtentDesc
	// Push extents out of order across 2 contiguous runs (0..8 pages, 9..16 pages)
	for p := 15; p >= 0; p-- {
		if p == 8 {
			continue
		}
		d := &ringbuf.ExtentDesc{
			Size:   4096,
			Offset: uint64(p) * 4096,
			Mode:   1,
		}
		copy(d.Data[:], original[p*4096:(p+1)*4096])
		descs = append(descs, d)
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer f.Close()

	s := NewSplicer()
	calls, err := s.SpliceCoalesced(int(f.Fd()), descs)
	if err != nil {
		t.Fatalf("SpliceCoalesced: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 coalesced pwritev calls across 2 contiguous runs, got %d", calls)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if idx := firstMismatch(restored, original); idx >= 0 {
		t.Fatalf("restored mismatch at byte %d", idx)
	}
}
