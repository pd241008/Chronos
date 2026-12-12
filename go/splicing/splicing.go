// Package splicing implements surgical extent restoration via targeted
// pwrite64 operations on the underlying file descriptors. When an anomaly
// is confirmed, the daemon replays the captured pre-image extent directly
// into the backing file at its original offset, avoiding full-file rewrites.
package splicing

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"chronosd/ringbuf"
)

const (
	pidfdOpenSyscall   = 434 // __NR_pidfd_open (x86_64)
	pidfdGetfdSyscall  = 438 // __NR_pidfd_getfd (x86_64)
)

// Splicer restores affected file regions by replaying inverse ring-buffer
// descriptors directly into the backing file descriptors.
type Splicer struct{}

// NewSplicer creates a Splicer.
func NewSplicer() *Splicer { return &Splicer{} }

// Splice restores the pre-image extent described by d by issuing a pwrite64
// of the captured pre-image bytes at the original file offset. It resolves
// the file path from /proc/<pid>/fd/<fd> and opens it for writing.
func (s *Splicer) Splice(d *ringbuf.ExtentDesc) error {
	if d.Size == 0 {
		return errors.New("splicing: zero-size extent")
	}
	if d.PID == 0 {
		return errors.New("splicing: missing pid")
	}

	path, err := resolvePath(d.PID, d.FD)
	if err != nil {
		return fmt.Errorf("splicing: resolve path pid=%d fd=%d: %w", d.PID, d.FD, err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("splicing: open %s: %w", path, err)
	}
	defer f.Close()

	// pwrite64(fd, data, size, offset)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PWRITE64,
		uintptr(f.Fd()),
		uintptr(unsafe.Pointer(&d.Data[0])),
		uintptr(d.Size),
		uintptr(d.Offset),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("splicing: pwrite64 %s offset=%d size=%d: %w",
			path, d.Offset, d.Size, errno)
	}
	return nil
}

// resolvePath resolves /proc/<pid>/fd/<fd> to the underlying file path.
func resolvePath(pid uint32, fd uint32) (string, error) {
	link := filepath.Join("/proc", fmt.Sprintf("%d", pid), "fd", fmt.Sprintf("%d", fd))
	path, err := os.Readlink(link)
	if err != nil {
		return "", fmt.Errorf("readlink %s: %w", link, err)
	}
	// Readlink may return a path like "/tmp/file" or "deleted:/tmp/file".
	path = cleanupDeleted(path)
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("splicing: resolved path not absolute: %s", path)
	}
	return path, nil
}

// cleanupDeleted strips the "deleted:" prefix Linux adds to unlinked but
// still-open file descriptors.
func cleanupDeleted(path string) string {
	for len(path) > 0 && path[0] == '\x00' {
		path = path[1:]
	}
	return path
}

// SpliceByPath restores the extent directly into a file path (bypassing
// /proc fd resolution). Useful for tests and for descriptors where the fd
// is not accessible.
func (s *Splicer) SpliceByPath(path string, d *ringbuf.ExtentDesc) error {
	if d.Size == 0 {
		return errors.New("splicing: zero-size extent")
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("splicing: open %s: %w", path, err)
	}
	defer f.Close()

	_, _, errno := syscall.Syscall6(
		syscall.SYS_PWRITE64,
		uintptr(f.Fd()),
		uintptr(unsafe.Pointer(&d.Data[0])),
		uintptr(d.Size),
		uintptr(d.Offset),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("splicing: pwrite64 %s offset=%d size=%d: %w",
			path, d.Offset, d.Size, errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FDATASYNC, uintptr(f.Fd()), 0, 0); errno != 0 {
		return fmt.Errorf("splicing: fdatasync %s offset=%d size=%d: %w",
			path, d.Offset, d.Size, errno)
	}
	return nil
}

// pidfdOpen returns a pidfd referring to the target process. The pidfd pins
// the process's file descriptors so they remain usable after the target is
// terminated.
func pidfdOpen(pid uint32) (int, error) {
	pfd, _, errno := syscall.Syscall(pidfdOpenSyscall, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_open pid=%d: %w", pid, errno)
	}
	return int(pfd), nil
}

// pidfdGetfd clones the target's file descriptor fd into the caller's fd
// table via pidfd_getfd. The returned fd refers to the same open file
// description and stays valid after the target dies.
func pidfdGetfd(pfd int, fd uint32) (int, error) {
	lfd, _, errno := syscall.Syscall(pidfdGetfdSyscall, uintptr(pfd), uintptr(fd), 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_getfd pidfd=%d fd=%d: %w", pfd, fd, errno)
	}
	return int(lfd), nil
}

// CloneVictimFD duplicates fd from pid's descriptor table into chronosd via
// pidfd_open + pidfd_getfd. Calling this BEFORE KillProcessTree guarantees the
// open file description remains usable even after SIGKILL tears down /proc/<pid>/fd.
func (s *Splicer) CloneVictimFD(pid uint32, fd uint32) (int, error) {
	if pid == 0 {
		return -1, errors.New("splicing: missing pid")
	}
	if fd == 0 {
		return -1, errors.New("splicing: invalid zero fd")
	}
	pfd, err := pidfdOpen(pid)
	if err != nil {
		return -1, fmt.Errorf("splicing: pidfd_open pid=%d: %w", pid, err)
	}
	lfd, err := pidfdGetfd(pfd, fd)
	syscall.Close(pfd)
	if err != nil {
		return -1, fmt.Errorf("splicing: pidfd_getfd pid=%d fd=%d: %w", pid, fd, err)
	}
	return lfd, nil
}

// ReplayAndSyncFD writes d's pre-image bytes into an already-cloned local fd
// and flushes via fdatasync, closing lfd on return.
func (s *Splicer) ReplayAndSyncFD(lfd int, d *ringbuf.ExtentDesc) error {
	defer syscall.Close(lfd)
	if d.Size == 0 {
		return errors.New("splicing: zero-size extent")
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PWRITE64,
		uintptr(lfd),
		uintptr(unsafe.Pointer(&d.Data[0])),
		uintptr(d.Size),
		uintptr(d.Offset),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("splicing: pwrite64 cloned fd offset=%d size=%d: %w",
			d.Offset, d.Size, errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FDATASYNC, uintptr(lfd), 0, 0); errno != 0 {
		return fmt.Errorf("splicing: fdatasync cloned fd offset=%d size=%d: %w",
			d.Offset, d.Size, errno)
	}
	return nil
}

// SpliceByPidFd restores d by cloning pid's fd via pidfd_open/pidfd_getfd and
// replaying d's pre-image followed by fdatasync.
func (s *Splicer) SpliceByPidFd(pid uint32, fd uint32, d *ringbuf.ExtentDesc) error {
	if d.Size == 0 {
		return errors.New("splicing: zero-size extent")
	}
	lfd, err := s.CloneVictimFD(pid, fd)
	if err != nil {
		return err
	}
	return s.ReplayAndSyncFD(lfd, d)
}

const maxIov = 1024

// SpliceDiscreteBatch replays descs using one SYS_PWRITE64 syscall per extent
// followed by one final SYS_FDATASYNC barrier (used to contrast individual
// syscalls against SpliceCoalesced's batched SYS_PWRITEV).
func (s *Splicer) SpliceDiscreteBatch(fd int, descs []*ringbuf.ExtentDesc) error {
	if fd < 0 {
		return errors.New("splicing: invalid fd")
	}
	for _, d := range descs {
		if d.Size == 0 || d.Size > uint64(len(d.Data)) {
			return fmt.Errorf("splicing: invalid extent size=%d", d.Size)
		}
		_, _, errno := syscall.Syscall6(
			syscall.SYS_PWRITE64,
			uintptr(fd),
			uintptr(unsafe.Pointer(&d.Data[0])),
			uintptr(d.Size),
			uintptr(d.Offset),
			0,
			0,
		)
		if errno != 0 {
			return fmt.Errorf("splicing: pwrite64 offset=%d size=%d: %w",
				d.Offset, d.Size, errno)
		}
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FDATASYNC, uintptr(fd), 0, 0); errno != 0 {
		return fmt.Errorf("splicing: fdatasync after discrete batch: %w", errno)
	}
	return nil
}

// SpliceCoalesced sorts pre-image extents by offset, merges contiguous runs
// into scattered I/O vectors up to maxIov per SYS_PWRITEV call, and issues a
// single final SYS_FDATASYNC barrier. Returns the number of pwritev syscalls.
func (s *Splicer) SpliceCoalesced(fd int, descs []*ringbuf.ExtentDesc) (int, error) {
	if fd < 0 {
		return 0, errors.New("splicing: invalid fd")
	}
	if len(descs) == 0 {
		return 0, nil
	}

	sorted := make([]*ringbuf.ExtentDesc, len(descs))
	copy(sorted, descs)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Offset < sorted[j].Offset
	})

	calls := 0
	i := 0
	iovs := make([]syscall.Iovec, 0, maxIov)

	for i < len(sorted) {
		baseOff := sorted[i].Offset
		nextOff := baseOff
		iovs = iovs[:0]

		for i < len(sorted) && len(iovs) < maxIov {
			cur := sorted[i]
			if cur.Size == 0 || cur.Size > uint64(len(cur.Data)) {
				return calls, fmt.Errorf("splicing: invalid extent size=%d", cur.Size)
			}
			if cur.Offset != nextOff && len(iovs) > 0 {
				break
			}
			if len(iovs) == 0 {
				baseOff = cur.Offset
			}
			iovs = append(iovs, syscall.Iovec{
				Base: &cur.Data[0],
				Len:  cur.Size,
			})
			nextOff = cur.Offset + cur.Size
			i++
		}

		// pwritev(fd, iov, iovcnt, off_lo, off_hi) on Linux
		_, _, errno := syscall.Syscall6(
			syscall.SYS_PWRITEV,
			uintptr(fd),
			uintptr(unsafe.Pointer(&iovs[0])),
			uintptr(len(iovs)),
			uintptr(uint32(baseOff)),
			uintptr(uint32(baseOff>>32)),
			0,
		)
		if errno != 0 {
			return calls, fmt.Errorf("splicing: pwritev offset=%d iovcnt=%d: %w",
				baseOff, len(iovs), errno)
		}
		calls++
	}

	if _, _, errno := syscall.Syscall(syscall.SYS_FDATASYNC, uintptr(fd), 0, 0); errno != 0 {
		return calls, fmt.Errorf("splicing: fdatasync after coalesced pwritev: %w", errno)
	}
	return calls, nil
}

// FreezeCgroup attempts to pause pid's cgroup v2 freezer via cgroup.freeze.
// If the process resides in a nested freezeable cgroup, returns an unfreeze
// closure; otherwise returns a descriptive error (e.g. root cgroup).
func FreezeCgroup(pid uint32) (func() error, error) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(int(pid)), "cgroup"))
	if err != nil {
		return nil, fmt.Errorf("freeze: read /proc/%d/cgroup: %w", pid, err)
	}
	rel := ""
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] == "0" {
			rel = strings.TrimSpace(parts[2])
			break
		}
	}
	if rel == "" || rel == "/" {
		return nil, errors.New("freeze: process in root cgroup without cgroup.freeze")
	}
	freezePath := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(rel, "/"), "cgroup.freeze")
	if err := os.WriteFile(freezePath, []byte("1"), 0644); err != nil {
		return nil, fmt.Errorf("freeze: write %s: %w", freezePath, err)
	}
	return func() error {
		return os.WriteFile(freezePath, []byte("0"), 0644)
	}, nil
}

// killProcess sends SIGKILL to p, ignoring ESRCH (already gone).
func killProcess(pid int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_KILL, uintptr(pid), uintptr(syscall.SIGKILL), 0)
	if errno == syscall.ESRCH {
		return nil
	}
	if errno != 0 {
		return fmt.Errorf("kill pid=%d: %w", pid, errno)
	}
	return nil
}

// KillProcessTree sends SIGKILL to pid and all of its descendants, then to
// pid itself. It walks /proc to discover children by PPid.
func KillProcessTree(pid uint32) error {
	target := int(pid)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return fmt.Errorf("killprocesstree: scan /proc: %w", err)
	}
	type procLink struct {
		pid  int
		ppid int
	}
	var procs []procLink
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		ppid, err := ppidOf(n)
		if err != nil {
			continue
		}
		procs = append(procs, procLink{pid: n, ppid: ppid})
	}
	// BFS from target, collecting descendants.
	seen := map[int]bool{target: true}
	frontier := []int{target}
	var kids []int
	for len(frontier) > 0 {
		var next []int
		for _, p := range frontier {
			for _, pr := range procs {
				if pr.ppid == p && !seen[pr.pid] {
					seen[pr.pid] = true
					next = append(next, pr.pid)
					kids = append(kids, pr.pid)
				}
			}
		}
		frontier = next
	}
	// Kill descendants first, then the target.
	for _, k := range kids {
		_ = killProcess(k)
	}
	return killProcess(target)
}

// ppidOf returns the parent PID of the given process by parsing /proc/pid/status.
func ppidOf(pid int) (int, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("malformed PPid line")
			}
			return strconv.Atoi(fields[1])
		}
	}
	return 0, fmt.Errorf("PPid not found")
}
