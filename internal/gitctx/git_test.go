package gitctx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Engram Test",
		"GIT_AUTHOR_EMAIL=engram@example.com",
		"GIT_COMMITTER_NAME=Engram Test",
		"GIT_COMMITTER_EMAIL=engram@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestDiscoverWorktreeSharedStoreAndDrift(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	mainRepo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(mainRepo, "internal", "store"), 0o755); err != nil {
		t.Fatal(err)
	}

	runGit(t, mainRepo, "init", "-b", "main")
	targetFile := filepath.Join(mainRepo, "internal", "store", "db.go")
	if err := os.WriteFile(targetFile, []byte("package store\n// v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainRepo, "add", "-A")
	runGit(t, mainRepo, "commit", "-m", "chore: initial commit")

	infoMain, err := Discover(ctx, mainRepo)
	if err != nil {
		t.Fatalf("Discover main failed: %v", err)
	}
	if infoMain.IsWorktree {
		t.Fatal("main repo should not report IsWorktree=true")
	}
	anchorSHA := infoMain.HeadSHA

	// Add a linked worktree and verify shared CommonDir, StorePath, and RepoID.
	wtPath := filepath.Join(tmp, "wt-feature")
	runGit(t, mainRepo, "worktree", "add", "-b", "feat/demo", wtPath, "main")

	infoWT, err := Discover(ctx, wtPath)
	if err != nil {
		t.Fatalf("Discover worktree failed: %v", err)
	}
	if !infoWT.IsWorktree {
		t.Fatal("linked worktree should report IsWorktree=true")
	}
	if infoWT.StorePath() != infoMain.StorePath() {
		t.Fatalf("worktree store path %q != main store path %q", infoWT.StorePath(), infoMain.StorePath())
	}
	if infoWT.RepoID != infoMain.RepoID {
		t.Fatalf("worktree RepoID %q != main RepoID %q", infoWT.RepoID, infoMain.RepoID)
	}

	// Fresh check at anchor commit.
	d0 := ComputeDrift(ctx, mainRepo, anchorSHA, infoMain.HeadSHA, []string{"internal/store/db.go"})
	if d0.Level != memory.FreshnessFresh {
		t.Fatalf("expected fresh drift, got %+v", d0)
	}

	// Make 1 small edit -> aging.
	if err := os.WriteFile(targetFile, []byte("package store\n// v2\nvar X = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainRepo, "add", "-A")
	runGit(t, mainRepo, "commit", "-m", "feat: touch db.go once")
	head2 := runGit(t, mainRepo, "rev-parse", "HEAD")

	d1 := ComputeDrift(ctx, mainRepo, anchorSHA, head2, []string{"internal/store/**"})
	if d1.Level != memory.FreshnessAging || d1.CommitsSince != 1 {
		t.Fatalf("expected aging with 1 commit, got %+v", d1)
	}

	// Delete file -> stale immediately.
	if err := os.Remove(targetFile); err != nil {
		t.Fatal(err)
	}
	dDel := ComputeDrift(ctx, mainRepo, anchorSHA, head2, []string{"internal/store/db.go"})
	if dDel.Level != memory.FreshnessStale || len(dDel.DeletedPaths) != 1 {
		t.Fatalf("expected stale with deleted path, got %+v", dDel)
	}

	// Git notes write/read round-trip.
	payload := []byte(`{"id":"mem_test"}` + "\n")
	if err := WriteNotesLedger(ctx, mainRepo, head2, payload); err != nil {
		t.Fatalf("WriteNotesLedger: %v", err)
	}
	notes, err := ReadNotesLedgers(ctx, mainRepo)
	if err != nil || len(notes) != 1 || string(notes[0]) != string(payload) {
		t.Fatalf("ReadNotesLedgers mismatch: notes=%v err=%v", notes, err)
	}
}
