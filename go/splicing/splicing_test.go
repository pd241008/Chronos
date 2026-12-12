package splicing

import (
	"os"
	"path/filepath"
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
