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

// SpliceByPidFd restores d by replaying its pre-image through the target
// process's fd, obtained race-free via pidfd_open/pidfd_getfd *before* the
// target is terminated. It fsyncs afterwards so the pre-image is durable.
func (s *Splicer) SpliceByPidFd(pid uint32, fd uint32, d *ringbuf.ExtentDesc) error {
	if d.Size == 0 {
		return errors.New("splicing: zero-size extent")
	}
	pfd, err := pidfdOpen(pid)
	if err != nil {
		return fmt.Errorf("splicing: pidfd_open pid=%d: %w", pid, err)
	}
	lfd, err := pidfdGetfd(pfd, fd)
	syscall.Close(pfd)
	if err != nil {
		return fmt.Errorf("splicing: pidfd_getfd pid=%d fd=%d: %w", pid, fd, err)
	}
	defer syscall.Close(lfd)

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
		return fmt.Errorf("splicing: pwrite64 pidfd offset=%d size=%d: %w",
			d.Offset, d.Size, errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FDATASYNC, uintptr(lfd), 0, 0); errno != 0 {
		return fmt.Errorf("splicing: fdatasync pidfd offset=%d size=%d: %w",
			d.Offset, d.Size, errno)
	}
	return nil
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
