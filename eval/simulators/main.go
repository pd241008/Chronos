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
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const blockSize = 16 // AES block size (bytes)

type result struct {
	Pattern          string  `json:"pattern"`
	Stride           int     `json:"stride"`
	FileCount        int     `json:"file_count"`
	FileSizeBytes    int64   `json:"file_size_bytes"`
	TotalBytes       int64   `json:"total_bytes"`
	TotalDurationNs  int64   `json:"total_duration_ns"`
	ThroughputMBps   float64 `json:"throughput_mb_per_sec"`
	PerFileLatencyNs []int64 `json:"per_file_latency_ns"`
	LatencyP50Ns     float64 `json:"latency_p50_ns"`
	LatencyP99Ns     float64 `json:"latency_p99_ns"`
	LatencyMeanNs    float64 `json:"latency_mean_ns"`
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

func main() {
	dir := flag.String("dir", "/tmp/chronos-sim", "target directory")
	files := flag.Int("files", 20, "number of files to encrypt")
	size := flag.Int64("size", 4096, "bytes per file")
	pattern := flag.String("pattern", "full", "encryption pattern: full|stride")
	stride := flag.Int("stride", 4, "stripe stride (blocks) for stride pattern")
	out := flag.String("out", "", "results JSON path (default stdout)")
	seed := flag.Int64("seed", 1, "random seed")
	flag.Parse()

	if err := os.MkdirAll(*dir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *dir, err)
		os.Exit(1)
	}

	rng := rand.New(rand.NewSource(*seed))
	key := makeKey([]byte{byte(*seed), byte(*seed >> 8), byte(*seed >> 16), byte(*seed >> 24)})

	latencies := make([]int64, 0, *files)
	var totalBytes int64
	totalStart := time.Now()

	for i := 0; i < *files; i++ {
		path := filepath.Join(*dir, fmt.Sprintf("sim-%04d.bin", i))
		buf := make([]byte, *size)
		if _, err := rng.Read(buf); err != nil {
			fmt.Fprintf(os.Stderr, "rand read: %v\n", err)
			os.Exit(1)
		}
		// Keep a pristine copy so stride encryption is deterministic per block.
		pristine := append([]byte(nil), buf...)

		start := time.Now()
		switch *pattern {
		case "stride":
			encryptStride(key, pristine, *stride)
			copy(buf, pristine)
		default: // "full"
			encryptFull(key, buf)
		}
		if err := os.WriteFile(path, buf, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", path, err)
			os.Exit(1)
		}
		latencies = append(latencies, time.Since(start).Nanoseconds())
		totalBytes += *size
	}

	totalDuration := time.Since(totalStart)
	sorted := append([]int64{}, latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	r := result{
		Pattern:          *pattern,
		Stride:           *stride,
		FileCount:        *files,
		FileSizeBytes:    *size,
		TotalBytes:       totalBytes,
		TotalDurationNs:  totalDuration.Nanoseconds(),
		ThroughputMBps:   float64(totalBytes) / totalDuration.Seconds() / (1 << 20),
		PerFileLatencyNs: latencies,
		LatencyP50Ns:     percentile(sorted, 0.50),
		LatencyP99Ns:     percentile(sorted, 0.99),
		LatencyMeanNs:    mean(latencies),
	}

	var outBytes []byte
	outBytes, _ = json.MarshalIndent(r, "", "  ")
	outBytes = append(outBytes, '\n')

	if *out != "" {
		if err := os.WriteFile(*out, outBytes, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *out, err)
			os.Exit(1)
		}
	} else {
		os.Stdout.Write(outBytes)
	}

	fmt.Fprintf(os.Stderr,
		"simulator: pattern=%s stride=%d files=%d size=%dB total=%.2fMB p50=%.0fus p99=%.0fus mean=%.0fus\n",
		*pattern, *stride, *files, *size,
		float64(totalBytes)/(1<<20),
		float64(r.LatencyP50Ns)/1e3, float64(r.LatencyP99Ns)/1e3, float64(r.LatencyMeanNs)/1e3,
	)
}
