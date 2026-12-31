//go:build unix

package store

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOBS02AcquireInitLockRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.lock")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "engram.db.init.lock")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireInitLock(linkPath)
	if err == nil {
		unlock()
		t.Fatal("expected acquireInitLock to reject symlinked lock path")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("expected ELOOP rejecting symlinked lock path, got %v", err)
	}

	danglingTarget := filepath.Join(dir, "must-not-exist")
	danglingLink := filepath.Join(dir, "dangling.init.lock")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}
	unlock, err = acquireInitLock(danglingLink)
	if err == nil {
		unlock()
		t.Fatal("expected acquireInitLock to reject dangling symlinked lock path")
	}
	if _, statErr := os.Stat(danglingTarget); !os.IsNotExist(statErr) {
		t.Fatalf("acquireInitLock created target through dangling symlink (stat err=%v)", statErr)
	}
}
