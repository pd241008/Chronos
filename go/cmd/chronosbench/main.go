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
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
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
		"blake3_hash_4KiB":       hash4k,
		"blake3_hash_1MiB":       hash1m,
		"blake3_verify_4KiB":     verify,
		"ringbuf_decode":         decode,
		"splice_pwrite_4KiB":     splice,
		"rollback_10k_40MiB":     benchRollback10k(sp),
		"blake3_parallel_16MiB":  benchBlake3Parallel(),
		"workload_rollbacks":     benchRealWorkloads(sp),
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

func benchRollback10k(sp *splicing.Splicer) map[string]any {
	const numExtents = 10000
	const totalBytes = numExtents * extentSize // 40,960,000 bytes (~39.06 MiB / 40.96 MB)
	dir, err := os.MkdirTemp("", "chronos-10k-*")
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer os.RemoveAll(dir)

	fpath := filepath.Join(dir, "corpus40m.bin")
	pristine := make([]byte, totalBytes)
	corrupt := make([]byte, totalBytes)
	descs := make([]*ringbuf.ExtentDesc, numExtents)
	for i := 0; i < numExtents; i++ {
		off := i * extentSize
		for j := 0; j < extentSize; j++ {
			pristine[off+j] = byte((i + j*7) & 0xff)
			corrupt[off+j] = 0xEE
		}
		d := &ringbuf.ExtentDesc{
			Size:   extentSize,
			Offset: uint64(off),
			Mode:   1,
		}
		copy(d.Data[:], pristine[off:off+extentSize])
		descs[i] = d
	}

	if err := os.WriteFile(fpath, corrupt, 0644); err != nil {
		return map[string]any{"error": err.Error()}
	}
	f, err := os.OpenFile(fpath, os.O_RDWR, 0)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer f.Close()

	// Measure 10,000 discrete pwrite64 syscalls + single fdatasync
	t0 := time.Now()
	if err := sp.SpliceDiscreteBatch(int(f.Fd()), descs); err != nil {
		return map[string]any{"error": err.Error()}
	}
	discreteMs := float64(time.Since(t0).Microseconds()) / 1000.0

	// Re-corrupt and measure coalesced pwritev + single fdatasync
	if err := os.WriteFile(fpath, corrupt, 0644); err != nil {
		return map[string]any{"error": err.Error()}
	}
	t1 := time.Now()
	calls, err := sp.SpliceCoalesced(int(f.Fd()), descs)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	coalescedMs := float64(time.Since(t1).Microseconds()) / 1000.0

	got, err := os.ReadFile(fpath)
	bitExact := err == nil && bytes.Equal(got, pristine)
	return map[string]any{
		"extents":                 numExtents,
		"total_bytes":             totalBytes,
		"discrete_pwrite64_ms":    discreteMs,
		"coalesced_pwritev_ms":    coalescedMs,
		"coalesced_pwritev_calls": calls,
		"coalesced_gb_per_sec":    (float64(totalBytes) / 1e9) / (coalescedMs / 1000.0),
		"speedup_vs_discrete":     discreteMs / coalescedMs,
		"bit_exact":               bitExact,
	}
}

func benchBlake3Parallel() map[string]any {
	const count = 4096 // 16 MiB across 4096 x 4KiB descriptors
	descs := make([]*ringbuf.ExtentDesc, count)
	for i := 0; i < count; i++ {
		d := &ringbuf.ExtentDesc{PID: uint32(i + 1), Size: extentSize}
		for j := 0; j < extentSize; j++ {
			d.Data[j] = byte((i*19 + j*3) & 0xff)
		}
		descs[i] = d
	}

	results := make(map[string]any)
	workerCounts := []int{1, 2, 4, runtime.NumCPU()}
	var baseMs float64
	for _, w := range workerCounts {
		// Warmup
		_, _ = blake3.VerifyParallel(descs[:256], w)
		t0 := time.Now()
		digests, err := blake3.VerifyParallel(descs, w)
		dt := float64(time.Since(t0).Microseconds()) / 1000.0
		if err != nil || len(digests) != count {
			results[fmt.Sprintf("workers_%d", w)] = map[string]any{"error": fmt.Sprintf("%v", err)}
			continue
		}
		gSink[0] ^= digests[0][0]
		if w == 1 {
			baseMs = dt
		}
		mbps := (float64(count*extentSize) / (1 << 20)) / (dt / 1000.0)
		results[fmt.Sprintf("workers_%d", w)] = map[string]any{
			"elapsed_ms": dt,
			"mb_per_sec": mbps,
			"speedup":    baseMs / dt,
		}
	}
	results["num_cpu"] = runtime.NumCPU()
	results["total_bytes"] = count * extentSize
	return results
}

func spawnFDHolder(path string) (*exec.Cmd, *os.File, uint32, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, 0, err
	}
	cmd := exec.Command("sleep", "30")
	cmd.ExtraFiles = []*os.File{f} // fd 3 in child
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, nil, 0, err
	}
	return cmd, f, uint32(cmd.Process.Pid), nil
}

func captureAndCorrupt(fpath string, corruptBytes int) ([]byte, []*ringbuf.ExtentDesc, error) {
	orig, err := os.ReadFile(fpath)
	if err != nil {
		return nil, nil, err
	}
	if corruptBytes > len(orig) {
		corruptBytes = len(orig)
	}
	nExt := (corruptBytes + extentSize - 1) / extentSize
	descs := make([]*ringbuf.ExtentDesc, 0, nExt)
	corrupt := append([]byte(nil), orig...)
	for off := 0; off < corruptBytes; off += extentSize {
		end := off + extentSize
		if end > len(orig) {
			end = len(orig)
		}
		d := &ringbuf.ExtentDesc{
			Size:   uint64(end - off),
			Offset: uint64(off),
			Mode:   1,
		}
		copy(d.Data[:], orig[off:end])
		descs = append(descs, d)
		for j := off; j < end; j++ {
			corrupt[j] = 0xDE
		}
	}
	if err := os.WriteFile(fpath, corrupt, 0644); err != nil {
		return nil, nil, err
	}
	return orig, descs, nil
}

func liveRestoreVictim(sp *splicing.Splicer, fpath string, corruptBytes int) (float64, []byte, error) {
	orig, descs, err := captureAndCorrupt(fpath, corruptBytes)
	if err != nil {
		return 0, nil, err
	}
	cmd, hf, pid, err := spawnFDHolder(fpath)
	if err != nil {
		return 0, nil, err
	}
	defer hf.Close()

	t0 := time.Now()
	lfd, err := sp.CloneVictimFD(pid, 3)
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return 0, nil, err
	}
	defer syscall.Close(lfd)
	if err := splicing.KillProcessTree(pid); err != nil {
		_, _ = cmd.Process.Wait()
		return 0, nil, err
	}
	_, _ = cmd.Process.Wait()
	if _, err := sp.SpliceCoalesced(lfd, descs); err != nil {
		return 0, nil, err
	}
	us := float64(time.Since(t0).Nanoseconds()) / 1000.0
	return us, orig, nil
}

func benchRealWorkloads(sp *splicing.Splicer) map[string]any {
	out := make(map[string]any)
	dir, err := os.MkdirTemp("", "chronos-workloads-*")
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer os.RemoveAll(dir)

	// 1. Real SQLite3 WAL database
	if _, err := exec.LookPath("sqlite3"); err == nil {
		dbPath := filepath.Join(dir, "orders.db")
		sqlInit := "PRAGMA journal_mode=WAL; CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT, val INT);"
		var sb strings.Builder
		sb.WriteString(sqlInit)
		for i := 1; i <= 500; i++ {
			sb.WriteString(fmt.Sprintf("INSERT INTO orders VALUES(%d,'sku-%04d',%d);", i, i, i*17))
		}
		sb.WriteString("PRAGMA wal_checkpoint(TRUNCATE);")
		if err := exec.Command("sqlite3", dbPath, sb.String()).Run(); err == nil {
			us, orig, rerr := liveRestoreVictim(sp, dbPath, 16384)
			chkOut, cerr := exec.Command("sqlite3", dbPath, "PRAGMA integrity_check; SELECT COUNT(*) FROM orders;").Output()
			after, _ := os.ReadFile(dbPath)
			out["sqlite3_wal"] = map[string]any{
				"restore_us":      us,
				"corrupted_bytes": minInt(16384, len(orig)),
				"integrity_check": strings.TrimSpace(string(chkOut)),
				"passed":          rerr == nil && cerr == nil && strings.Contains(string(chkOut), "ok\n500") && bytes.Equal(after, orig),
			}
		}
	}

	// 2. Real Git repository index + objects
	if _, err := exec.LookPath("git"); err == nil {
		repoDir := filepath.Join(dir, "repo")
		_ = os.MkdirAll(repoDir, 0755)
		runGit := func(args ...string) error {
			c := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
			return c.Run()
		}
		_ = runGit("init", "-q")
		_ = runGit("config", "user.email", "chronos@test.local")
		_ = runGit("config", "user.name", "Chronos")
		for i := 0; i < 16; i++ {
			_ = os.WriteFile(filepath.Join(repoDir, fmt.Sprintf("mod_%02d.txt", i)),
				[]byte(fmt.Sprintf("module content line %d\n", i)), 0644)
		}
		_ = runGit("add", ".")
		_ = runGit("commit", "-q", "-m", "init")
		idxPath := filepath.Join(repoDir, ".git", "index")
		us, orig, rerr := liveRestoreVictim(sp, idxPath, 4096)
		fsckErr := runGit("fsck", "--full", "--no-progress")
		after, _ := os.ReadFile(idxPath)
		out["git_index"] = map[string]any{
			"restore_us":      us,
			"corrupted_bytes": minInt(4096, len(orig)),
			"git_fsck_ok":     fsckErr == nil,
			"passed":          rerr == nil && fsckErr == nil && bytes.Equal(after, orig),
		}
	}

	// 3. Binary float32 vector index shard (256 x 128-dim = 128 KiB)
	vecPath := filepath.Join(dir, "vectors.hnsw")
	vecData := make([]byte, 256*128*4)
	for i := range vecData {
		vecData[i] = byte((i*13 + 7) & 0xff)
	}
	if err := os.WriteFile(vecPath, vecData, 0644); err == nil {
		us, orig, rerr := liveRestoreVictim(sp, vecPath, 32768)
		after, _ := os.ReadFile(vecPath)
		h1 := sha256.Sum256(orig)
		h2 := sha256.Sum256(after)
		out["vector_shard"] = map[string]any{
			"restore_us":      us,
			"corrupted_bytes": 32768,
			"sha256_match":    h1 == h2,
			"passed":          rerr == nil && h1 == h2,
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
