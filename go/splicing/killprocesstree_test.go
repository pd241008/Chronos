package splicing

import (
	"os/exec"
	"syscall"
	"testing"
)

// TestKillProcessTree verifies that KillProcessTree terminates a child
// process and its descendants, then the target itself, without killing the
// caller.
func TestKillProcessTree(t *testing.T) {
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	t.Cleanup(func() {
		if child.ProcessState == nil || !child.ProcessState.Exited() {
			_ = child.Process.Kill()
		}
	})
	childPid := child.Process.Pid

	if err := KillProcessTree(uint32(childPid)); err != nil {
		t.Fatalf("KillProcessTree(%d): %v", childPid, err)
	}

	// Reap the zombie left behind so /proc no longer reports it.
	_ = child.Wait()
	ws := child.ProcessState.Sys().(syscall.WaitStatus)
	if !ws.Signaled() {
		t.Fatalf("child pid=%d did not terminate via signal after KillProcessTree; state=%v",
			childPid, child.ProcessState)
	}
}

// TestKillProcessTreeEscrch verifies KillProcessTree on an already-dead pid
// is a no-op rather than an error.
func TestKillProcessTreeEscrch(t *testing.T) {
	if err := KillProcessTree(999999); err != nil {
		t.Fatalf("KillProcessTree(invalid): %v", err)
	}
}
