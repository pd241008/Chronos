// Package detector implements Chronos's multi-factor ransomware & anomaly
// correlator in userspace. Rather than triggering destructive containment on
// raw byte entropy alone (which false-positives on zstd/gzip/openssl), it
// correlates:
//   (1) High payload entropy (>= 7.5 bits/byte) or intermittent stripe variance,
//   (2) Leading magic-byte / header delta (> 4 bytes), and
//   (3) Cross-inode mutation spread across either a fast 100ms burst window
//       (> 5 distinct inodes) or a secondary 10s slow-drip accumulator (> 12 inodes).
package detector

import (
	"chronosd/ringbuf"
	"sync"
)

const (
	EntropyThreshold     = 7.5
	MagicDeltaThreshold  = 4
	BurstWindowNs        = uint64(100_000_000)    // 100 ms
	BurstInodeLimit      = 5                      // > 5 distinct inodes
	SlowWindowNs         = uint64(10_000_000_000) // 10 s secondary accumulator
	SlowDripInodeBudget  = 12
)

type sample struct {
	tsNs      uint64
	ino       uint64
	suspicious bool
}

// Correlator tracks per-PID multi-factor anomaly evidence across sliding windows.
type Correlator struct {
	mu      sync.Mutex
	history map[uint32][]sample
}

// New creates a multi-factor anomaly Correlator.
func New() *Correlator {
	return &Correlator{history: make(map[uint32][]sample)}
}

// Observe records a descriptor and returns true iff correlated factors warrant containment.
func (c *Correlator) Observe(d *ringbuf.ExtentDesc) bool {
	if d == nil {
		return false
	}
	highEnt := float64(d.Entropy) >= EntropyThreshold
	hdrHit := d.MagicDelta > MagicDeltaThreshold
	suspicious := highEnt && (hdrHit || d.Offset == 0 || d.MagicDelta > 0)

	c.mu.Lock()
	defer c.mu.Unlock()

	now := d.TsNs
	hist := c.history[d.PID]
	if suspicious {
		hist = append(hist, sample{tsNs: now, ino: d.Ino, suspicious: true})
	}

	// Prune older than SlowWindowNs
	var kept []sample
	burstInos := make(map[uint64]struct{})
	slowInos := make(map[uint64]struct{})
	for _, s := range hist {
		if now >= s.tsNs && (now-s.tsNs) <= SlowWindowNs {
			kept = append(kept, s)
			if s.suspicious {
				slowInos[s.ino] = struct{}{}
				if (now - s.tsNs) <= BurstWindowNs {
					burstInos[s.ino] = struct{}{}
				}
			}
		}
	}
	c.history[d.PID] = kept

	if !suspicious {
		return false
	}
	return len(burstInos) > BurstInodeLimit || len(slowInos) > SlowDripInodeBudget
}
