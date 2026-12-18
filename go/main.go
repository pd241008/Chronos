// Package main is the Chronos userspace orchestration daemon.
//
// It consumes eBPF ring-buffer telemetry via zero-copy shared memory,
// verifies pre-image integrity with BLAKE3 Merkle commitments, and performs
// surgical extent splicing via targeted pwrite64 calls to restore affected
// file regions when an anomaly is confirmed.
//
// Pipeline per extent descriptor:
//   ringbuf.Read() -> Merkle.VerifyExtent() -> (anomaly?) Splicer.Splice()
//   Each stage is timed and logged to the telemetry CSV.
//
// Build:   cd go && go build -o chronosd .
// Run:     sudo ./chronosd -ringbuf /sys/fs/bpf/chronos_ringbuf -log latency.csv
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"chronosd/blake3"
	"chronosd/ringbuf"
	"chronosd/splicing"
	"chronosd/telemetry"
)

var (
	ringbufPath = flag.String("ringbuf", "/sys/fs/bpf/chronos_ringbuf",
		"pinned eBPF ringbuf path")
	logFile = flag.String("log", "", "latency breakdown CSV path")
	verify  = flag.Bool("verify", true,
		"enable BLAKE3 Merkle pre-image verification")
)

func main() {
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Println("chronosd: starting userspace orchestration layer")

	// Open the pinned eBPF ring buffer (zero-copy shared memory).
	rb, err := ringbuf.Open(*ringbufPath)
	if err != nil {
		log.Fatalf("ringbuf open: %v", err)
	}
	defer rb.Close()

	merkle := blake3.NewMerkle()
	splicer := splicing.NewSplicer()
	tel := telemetry.New(*logFile)
	defer tel.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	// Asynchronous consumption loop. Each iteration processes one extent
	// descriptor end-to-end without holding any global lock (lock-free per
	// descriptor); the ringbuf reader owns its own atomic consumer cursor.
	go func() {
		for {
			select {
			case <-stop:
				rb.Stop()
				return
			default:
				desc, err := rb.Read()
				if err != nil {
					if err == ringbuf.ErrStopped {
						return
					}
					log.Printf("ringbuf read: %v", err)
					continue
				}

				processDescriptor(desc, merkle, splicer, tel)
			}
		}
	}()

	log.Println("chronosd: consumption loop running; awaiting descriptors")
	<-stop
	log.Println("chronosd: shutting down")
}

// processDescriptor handles a single extent descriptor: verify integrity
// with BLAKE3 Merkle, and if anomalous, surgically splice the pre-image
// back into the backing file.
func processDescriptor(d *ringbuf.ExtentDesc,
	merkle *blake3.Merkle, splicer *splicing.Splicer, tel *telemetry.Logger) {

	// Stage 1: cryptographic verification of the pre-image extent.
	t0 := time.Now()
	ok, err := merkle.VerifyExtent(d)
	tel.Observe(telemetry.MetricDescriptorUs, time.Since(t0), d.PID)
	if err != nil {
		log.Printf("merkle verify pid=%d err=%v", d.PID, err)
		return
	}

	if !*verify {
		// Verification disabled: trust the descriptor and restore.
		ok = true
	}

	if ok {
		// Only attempt a real restore when we have a live fd, a non-empty
		// extent, and clean pre-image bytes captured via the folio kfunc.
		// Metadata-only descriptors (fd/offset not populated without BTF,
		// or pre-image bytes not captured without the support module) are
		// detection-only: we log them but never kill or splice.
		if d.Size > 0 && d.FD > 0 && d.DataValid != 0 {
			// Race-free restore: duplicate the target fd via pidfd BEFORE
			// terminating the process, so the fd survives /proc/<pid>/fd teardown.
			clonedFD, err := splicer.CloneVictimFD(d.PID, d.FD)
			if err != nil {
				log.Printf("clone fd pid=%d fd=%d err=%v", d.PID, d.FD, err)
				return
			}
			if d.PID != uint32(os.Getpid()) {
				if err := splicing.KillProcessTree(d.PID); err != nil {
					log.Printf("kill tree pid=%d err=%v", d.PID, err)
				}
			}
			t1 := time.Now()
			if err := splicer.ReplayAndSyncFD(clonedFD, d); err != nil {
				log.Printf("splice pid=%d fd=%d err=%v", d.PID, d.FD, err)
				tel.Observe(telemetry.MetricSpliceUs, time.Since(t1), d.PID)
				return
			}
			tel.Observe(telemetry.MetricSpliceUs, time.Since(t1), d.PID)
			tel.Observe(telemetry.MetricEvent, 0, d.PID)
			log.Printf("chronosd: restored extent pid=%d ino=%d offset=%d size=%d mode=%d",
				d.PID, d.Ino, d.Offset, d.Size, d.Mode)
		} else if d.Size > 0 && d.FD > 0 && d.DataValid == 0 {
			log.Printf("chronosd: fd populated but no pre-image data; detection-only pid=%d size=%d",
				d.PID, d.Size)
		} else if d.Size > 0 && d.FD == 0 {
			if d.DataValid != 0 {
				log.Printf("chronosd: pre-image captured but fd not populated; detection-only pid=%d size=%d",
					d.PID, d.Size)
			} else {
				log.Printf("chronosd: detection-only extent pid=%d size=%d mode=%d " +
					"(fd not populated; restore deferred until BTF capture)",
					d.PID, d.Size, d.Mode)
			}
		} else {
			log.Printf("chronosd: pre-image integrity check FAILED pid=%d; skipping restore",
				d.PID)
		}
	} else {
		log.Printf("chronosd: pre-image integrity check FAILED pid=%d; skipping restore",
			d.PID)
	}

	tel.Observe(telemetry.MetricContainment, time.Since(time.Unix(0, int64(d.TsNs))), d.PID)
}
