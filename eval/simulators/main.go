// Chronos ransomware simulator.
//
// Produces a controlled encryption workload (full-file or intermittent-stride
// stripe encryption) and writes machine-readable timing JSON. Used by the
// reproducibility harness to generate a realistic encryption workload against
// which the eBPF interception + userspace restore pipeline can be measured.
//
// This simulator only encrypts files; it does not hook the kernel or measure
// detection latency. Detection latency is measured separately by
// kernel/ebpf/test/bench_e2e (interception -> ringbuf delivery) while the
// simulator runs.
//
// Usage:
//
//	go run . -dir /tmp/chronos-sim -files 20 -size 4096 -pattern full -out results/simulator.json
//	go run . -dir /tmp/chronos-sim -files 20 -size 4096 -pattern stride -stride 4 -out results/simulator.json
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const blockSize = 16 // AES block size (bytes)

type result struct {
	Cipher              string  `json:"cipher"`
	Pattern             string  `json:"pattern"`
	Stride              int     `json:"stride"`
	FileCount           int     `json:"file_count"`
	FileSizeBytes       int64   `json:"file_size_bytes"`
	TotalBytes          int64   `json:"total_bytes"`
	TotalDurationNs     int64   `json:"total_duration_ns"`
	ThroughputMBps      float64 `json:"throughput_mb_per_sec"`
	MeanEntropyBits     float64 `json:"mean_entropy_bits_per_byte"`
	FullEntropyFlagsPct float64 `json:"full_entropy_flags_pct"`
	BimodalDetectPct    float64 `json:"bimodal_detect_pct"`
	CombinedDetectPct   float64 `json:"combined_detect_pct"`
	PerFileLatencyNs    []int64 `json:"per_file_latency_ns,omitempty"`
	LatencyP50Ns        float64 `json:"latency_p50_ns"`
	LatencyP99Ns        float64 `json:"latency_p99_ns"`
	LatencyMeanNs       float64 `json:"latency_mean_ns"`
}

func percentile(sorted []int64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(q * float64(len(sorted)-1))
	return float64(sorted[idx])
}

func mean(v []int64) float64 {
	if len(v) == 0 {
		return 0
	}
	var s int64
	for _, x := range v {
		s += x
	}
	return float64(s) / float64(len(v))
}

// makeKey derives a 32-byte AES-256 key from a seed.
func makeKey(seed []byte) []byte {
	key := make([]byte, 32)
	copy(key, seed)
	for i := len(seed); i < 32; i++ {
		key[i] = byte(i)
	}
	return key
}

// encryptFull encrypts the entire buffer in place with AES-256-CTR.
func encryptFull(key []byte, buf []byte) {
	block, _ := aes.NewCipher(key)
	stream := cipher.NewCTR(block, make([]byte, blockSize))
	stream.XORKeyStream(buf, buf)
}

// encryptStride encrypts every `stride`-th AES block (16 bytes) in place,
// leaving the rest untouched — modeling intermittent stripe encryption.
func encryptStride(key []byte, buf []byte, stride int) {
	block, _ := aes.NewCipher(key)
	blocks := len(buf) / blockSize
	ctr := make([]byte, blockSize)
	for b := 0; b < blocks; b += stride {
		// Per-block counter = block index, so each block gets unique keystream.
		binary.BigEndian.PutUint64(ctr, uint64(b))
		stream := cipher.NewCTR(block, ctr)
		off := b * blockSize
		stream.XORKeyStream(buf[off:off+blockSize], buf[off:off+blockSize])
	}
}

func chachaQuarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]; s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]; s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]; s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]; s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key []byte, counter uint32, nonce []byte) [64]byte {
	var state [16]uint32
	state[0], state[1], state[2], state[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		state[4+i] = binary.LittleEndian.Uint32(key[4*i : 4*(i+1)])
	}
	state[12] = counter
	for i := 0; i < 3; i++ {
		state[13+i] = binary.LittleEndian.Uint32(nonce[4*i : 4*(i+1)])
	}
	work := state
	for i := 0; i < 10; i++ {
		chachaQuarterRound(&work, 0, 4, 8, 12)
		chachaQuarterRound(&work, 1, 5, 9, 13)
		chachaQuarterRound(&work, 2, 6, 10, 14)
		chachaQuarterRound(&work, 3, 7, 11, 15)
		chachaQuarterRound(&work, 0, 5, 10, 15)
		chachaQuarterRound(&work, 1, 6, 11, 12)
		chachaQuarterRound(&work, 2, 7, 8, 13)
		chachaQuarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:4*(i+1)], work[i]+state[i])
	}
	return out
}

func encryptChaCha20Stride(key []byte, buf []byte, stride int) {
	if stride <= 1 {
		stride = 1
	}
	nonce := make([]byte, 12)
	blocks := len(buf) / blockSize
	var cachedBlkIdx uint32 = ^uint32(0)
	var cachedStream [64]byte
	for b := 0; b < blocks; b += stride {
		blk := uint32((b * blockSize) / 64)
		if blk != cachedBlkIdx {
			cachedStream = chacha20Block(key, blk, nonce)
			cachedBlkIdx = blk
		}
		kOff := (b * blockSize) % 64
		off := b * blockSize
		for j := 0; j < blockSize; j++ {
			buf[off+j] ^= cachedStream[kOff+j]
		}
	}
}

func fillStructuredPlaintext(buf []byte, seed int) {
	rec := fmt.Sprintf("RECORD:%04d,USER:alice,STATUS:COMMIT,PAYLOAD:sqlite_btree_tuple_", seed)
	for i := range buf {
		buf[i] = rec[i%len(rec)]
	}
}

func shannonEntropy8(buf []byte) float64 {
	if len(buf) == 0 {
		return 0
	}
	var hist [256]int
	for _, b := range buf {
		hist[b]++
	}
	n := float64(len(buf))
	h := 0.0
	for _, c := range hist {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// matches C chronos_strided_bimodal: high >= 2 stripes (>=14 distinct) & low >= 2 stripes (<=10 distinct)
func isBimodalStriped(buf []byte) bool {
	high, low := 0, 0
	for pos := 0; pos+16 <= len(buf) && pos < 1024; pos += 16 {
		var seen [256]bool
		d := 0
		for j := 0; j < 16; j++ {
			b := buf[pos+j]
			if !seen[b] {
				seen[b] = true
				d++
			}
		}
		if d >= 14 {
			high++
		} else if d <= 10 {
			low++
		}
	}
	return high >= 2 && low >= 2
}

func runCase(dir, cip, pattern string, stride, files int, size int64, seed int64, keepLat bool) result {
	key := makeKey([]byte{byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24)})
	latencies := make([]int64, 0, files)
	var totalBytes int64
	var sumEnt float64
	fullFlags, bimodalFlags, combinedFlags := 0, 0, 0

	totalStart := time.Now()
	for i := 0; i < files; i++ {
		path := filepath.Join(dir, fmt.Sprintf("sim-%s-%s-s%d-%04d.bin", cip, pattern, stride, i))
		buf := make([]byte, size)
		fillStructuredPlaintext(buf, int(seed)+i)

		start := time.Now()
		s := stride
		if pattern == "full" {
			s = 1
		}
		if cip == "chacha20" {
			encryptChaCha20Stride(key, buf, s)
		} else if s <= 1 {
			encryptFull(key, buf)
		} else {
			encryptStride(key, buf, s)
		}
		if err := os.WriteFile(path, buf, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", path, err)
			os.Exit(1)
		}
		latencies = append(latencies, time.Since(start).Nanoseconds())
		totalBytes += size

		h := shannonEntropy8(buf)
		sumEnt += h
		fHit := h >= 7.5
		bHit := isBimodalStriped(buf)
		if fHit {
			fullFlags++
		}
		if bHit {
			bimodalFlags++
		}
		if fHit || bHit {
			combinedFlags++
		}
	}
	totalDuration := time.Since(totalStart)
	sorted := append([]int64{}, latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var outLat []int64
	if keepLat {
		outLat = latencies
	}
	return result{
		Cipher:              cip,
		Pattern:             pattern,
		Stride:              stride,
		FileCount:           files,
		FileSizeBytes:       size,
		TotalBytes:          totalBytes,
		TotalDurationNs:     totalDuration.Nanoseconds(),
		ThroughputMBps:      float64(totalBytes) / totalDuration.Seconds() / (1 << 20),
		MeanEntropyBits:     sumEnt / float64(files),
		FullEntropyFlagsPct: 100.0 * float64(fullFlags) / float64(files),
		BimodalDetectPct:    100.0 * float64(bimodalFlags) / float64(files),
		CombinedDetectPct:   100.0 * float64(combinedFlags) / float64(files),
		PerFileLatencyNs:    outLat,
		LatencyP50Ns:        percentile(sorted, 0.50),
		LatencyP99Ns:        percentile(sorted, 0.99),
		LatencyMeanNs:       mean(latencies),
	}
}

func main() {
	dir := flag.String("dir", "/tmp/chronos-sim", "target directory")
	files := flag.Int("files", 20, "number of files to encrypt")
	size := flag.Int64("size", 4096, "bytes per file")
	pattern := flag.String("pattern", "full", "encryption pattern: full|stride")
	cip := flag.String("cipher", "aes", "cipher: aes|chacha20")
	stride := flag.Int("stride", 4, "stripe stride (blocks) for stride pattern")
	sweep := flag.Bool("sweep", false, "run full ChaCha20+AES intermittent stride sweep S=1,2,4,8,16")
	out := flag.String("out", "", "results JSON path (default stdout)")
	seed := flag.Int64("seed", 1, "random seed")
	flag.Parse()

	if err := os.MkdirAll(*dir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *dir, err)
		os.Exit(1)
	}

	var outBytes []byte
	if *sweep {
		var cases []result
		for _, c := range []string{"aes", "chacha20"} {
			cases = append(cases, runCase(*dir, c, "full", 1, *files, *size, *seed, false))
			for _, s := range []int{2, 4, 8, 16} {
				cases = append(cases, runCase(*dir, c, "stride", s, *files, *size, *seed, false))
			}
		}
		payload := map[string]any{
			"benchmark": "cipher_stride_sweep",
			"cases":     cases,
		}
		outBytes, _ = json.MarshalIndent(payload, "", "  ")
		outBytes = append(outBytes, '\n')
	} else {
		r := runCase(*dir, *cip, *pattern, *stride, *files, *size, *seed, true)
		outBytes, _ = json.MarshalIndent(r, "", "  ")
		outBytes = append(outBytes, '\n')
		fmt.Fprintf(os.Stderr,
			"simulator: cipher=%s pattern=%s stride=%d files=%d size=%dB total=%.2fMB ent=%.2f bimodal=%.0f%%\n",
			*cip, *pattern, *stride, *files, *size,
			float64(r.TotalBytes)/(1<<20), r.MeanEntropyBits, r.BimodalDetectPct,
		)
	}

	if *out != "" {
		if err := os.WriteFile(*out, outBytes, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *out, err)
			os.Exit(1)
		}
	} else {
		os.Stdout.Write(outBytes)
	}
}
