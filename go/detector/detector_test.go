package detector

import (
	"testing"

	"chronosd/ringbuf"
)

func TestBenignSingleTargetHighEntropyNoFalsePositive(t *testing.T) {
	c := New()
	// Single-file compressor (e.g. zstd/gzip writing 500 high-entropy blocks to 1 inode)
	var ts uint64 = 1_000_000_000
	for i := 0; i < 500; i++ {
		d := &ringbuf.ExtentDesc{
			PID:        42,
			Ino:        1001,
			Offset:     uint64(i * 4096),
			TsNs:       ts + uint64(i)*100_000,
			Entropy:    7.95,
			MagicDelta: 8,
		}
		if c.Observe(d) {
			t.Fatalf("false positive on single-inode high-entropy stream at block %d", i)
		}
	}
}

func TestFastBurstTriggersAboveFiveInodes(t *testing.T) {
	c := New()
	var ts uint64 = 2_000_000_000
	triggeredAt := -1
	for ino := 1; ino <= 8; ino++ {
		d := &ringbuf.ExtentDesc{
			PID:        77,
			Ino:        uint64(ino),
			Offset:     0,
			TsNs:       ts + uint64(ino)*5_000_000, // 5ms apart (inside 100ms)
			Entropy:    7.84,
			MagicDelta: 16,
		}
		if c.Observe(d) {
			triggeredAt = ino
			break
		}
	}
	if triggeredAt != 6 {
		t.Fatalf("expected trigger at 6th distinct inode (>5 in 100ms), got %d", triggeredAt)
	}
}

func TestLowAndSlowDripCaughtBySecondaryWindow(t *testing.T) {
	c := New()
	// Evasion attempt: 4 distinct files every 110ms (never exceeds 5 in any 100ms window)
	var ts uint64 = 10_000_000_000
	caught := false
	for round := 0; round < 5; round++ {
		baseTs := ts + uint64(round)*110_000_000
		for j := 0; j < 4; j++ {
			ino := uint64(round*4 + j + 1)
			d := &ringbuf.ExtentDesc{
				PID:        99,
				Ino:        ino,
				Offset:     0,
				TsNs:       baseTs + uint64(j)*1_000_000,
				Entropy:    7.82,
				MagicDelta: 12,
			}
			if c.Observe(d) {
				caught = true
				break
			}
		}
		if caught {
			break
		}
	}
	if !caught {
		t.Fatalf("low-and-slow 4-files/110ms drip evaded 10s secondary budget")
	}
}
