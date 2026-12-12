// Command chronosbench measures the userspace components of the Chronos
// pipeline (BLAKE3 hashing/verification, ring-buffer descriptor decoding,
// and surgical pwrite64 splicing) and emits machine-readable JSON.
//
// It deliberately measures only code paths that exist in this repository;
// it does not fabricate end-to-end containment numbers. Pair it with
// kernel/ebpf/test/bench_e2e for the interception layer.
//
// Usage: chronosbench [-out results.json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"syscall"
	"time"

	"chronosd/blake3"
	"chronosd/ringbuf"
	"chronosd/splicing"
)

const (
	warmupIters  = 200
	measureIters = 5000
	extentSize   = 4096
	bigSize      = 256 << 10
)

var gSink [32]byte

type opStats struct {
	NsPerOp   float64 `json:"ns_per_op"`
	OpsPerSec float64 `json:"ops_per_sec,omitempty"`
	GBPerSec  float64 `json:"gb_per_sec,omitempty"`
	P50Ns     float64 `json:"p50_ns,omitempty"`
	P99Ns     float64 `json:"p99_ns,omitempty"`
}

type report struct {
	Benchmark string                     `json:"benchmark"`
	Kernel    string                     `json:"kernel"`
	Machine   string                     `json:"machine"`
	GoVersion string                     `json:"go_version"`
	Results   map[string]json.RawMessage `json:"results"`
}

func measured(name string, fn func(), size int) opStats {
	for i := 0; i < warmupIters; i++ {
		fn()
	}
	t0 := time.Now()
	for i := 0; i < measureIters; i++ {
		fn()
	}
	elapsed := time.Since(t0)
	perOp := float64(elapsed.Nanoseconds()) / float64(measureIters)
	s := opStats{NsPerOp: perOp, OpsPerSec: 1e9 / perOp}
	if size > 0 {
		s.GBPerSec = (float64(size) * float64(measureIters)) /
			elapsed.Seconds() / (1 << 30)
	}
	return s
}

func percentile(sorted []int64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(q * float64(len(sorted)-1))
	return float64(sorted[idx])
}

func main() {
	outPath := flag.String("out", "", "JSON output path (default stdout)")
	flag.Parse()

	var uts syscall.Utsname
	kernel, machine := "unknown", "unknown"
	if err := syscall.Uname(&uts); err == nil {
		kernel = cstr(uts.Release[:])
		machine = cstr(uts.Machine[:])
	}

	data4k := make([]byte, extentSize)
	data1m := make([]byte, bigSize)
	for i := range data4k {
		data4k[i] = byte(i*131 + 17)
	}
	for i := range data1m {
		data1m[i] = byte(i*37 + 11)
	}

	desc := &ringbuf.ExtentDesc{Size: extentSize, Offset: 0, PID: uint32(os.Getpid()), FD: 3}
	copy(desc.Data[:], data4k)
	merkle := blake3.NewMerkle()

	hash4k := measured("blake3_hash_4KiB", func() { gSink = blake3.Hash(data4k) }, extentSize)
	hash1m := measured("blake3_hash_1MiB", func() { gSink = blake3.Hash(data1m) }, bigSize)
	verify := measured("blake3_verify_4KiB", func() {
		ok, _ := merkle.VerifyExtent(desc)
		if ok {
			gSink[0] ^= 0
		}
	}, extentSize)

	// Ring-buffer decode: marshal once, then repeatedly decode.
	buf := make([]byte, ringbuf.ExtentDescSize())
	if _, err := ringbuf.MarshalExtentDesc(desc, buf); err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	decode := measured("ringbuf_decode", func() {
		d, err := ringbuf.DecodeExtentDesc(buf)
		if err == nil {
			gSink[1] ^= byte(d.Size)
		}
	}, 0)

	// Surgical splice: real pwrite64 back into a temp file.
	tmp, err := os.CreateTemp("", "chronos-bench-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "temp file: %v\n", err)
		os.Exit(1)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(make([]byte, extentSize)); err != nil {
		fmt.Fprintf(os.Stderr, "seed: %v\n", err)
		os.Exit(1)
	}
	tmp.Close()

	sp := splicing.NewSplicer()
	spDesc := &ringbuf.ExtentDesc{Size: extentSize, Offset: 0}
	copy(spDesc.Data[:], data4k)

	// Warmup then per-op timing for p50/p99.
	for i := 0; i < 200; i++ {
		if err := sp.SpliceByPath(tmpPath, spDesc); err != nil {
			fmt.Fprintf(os.Stderr, "splice warmup: %v\n", err)
			os.Exit(1)
		}
	}
	lat := make([]int64, 0, measureIters)
	t0 := time.Now()
	for i := 0; i < measureIters; i++ {
		s := time.Now()
		if err := sp.SpliceByPath(tmpPath, spDesc); err != nil {
			fmt.Fprintf(os.Stderr, "splice: %v\n", err)
			os.Exit(1)
		}
		lat = append(lat, time.Since(s).Nanoseconds())
	}
	total := time.Since(t0)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	splice := opStats{
		NsPerOp:   float64(total.Nanoseconds()) / float64(measureIters),
		OpsPerSec: float64(measureIters) / total.Seconds(),
		P50Ns:     percentile(lat, 0.50),
		P99Ns:     percentile(lat, 0.99),
	}

	raw := map[string]any{
		"blake3_hash_4KiB":   hash4k,
		"blake3_hash_1MiB":   hash1m,
		"blake3_verify_4KiB": verify,
		"ringbuf_decode":     decode,
		"splice_pwrite_4KiB": splice,
	}

	rep := report{
		Benchmark: "components",
		Kernel:    kernel,
		Machine:   machine,
		GoVersion: runtime.Version(),
		Results:   make(map[string]json.RawMessage),
	}
	for k, v := range raw {
		b, _ := json.Marshal(v)
		rep.Results[k] = b
	}

	out := os.Stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create %s: %v\n", *outPath, err)
			os.Exit(1)
		}
		defer f.Close()
		out = f
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(os.Stderr, "encode: %v\n", err)
		os.Exit(1)
	}
	if *outPath != "" {
		fmt.Fprintf(os.Stderr,
			"chronosbench: blake3 4KiB=%.1fns 1MiB=%.1fns verify=%.1fns "+
				"decode=%.1fns splice=%.1fns\n",
			hash4k.NsPerOp, hash1m.NsPerOp, verify.NsPerOp,
			decode.NsPerOp, splice.NsPerOp)
	}
}

func cstr(b []int8) string {
	var out []byte
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
