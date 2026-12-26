package gitctx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestUnbornRepoDivergedBranchAndNonGit(t *testing.T) {
	ctx := context.Background()

	// Non-git dir should error cleanly.
	if _, err := Discover(ctx, t.TempDir()); err == nil {
		t.Fatal("expected error outside git repo")
	}

	// Unborn repository (0 commits) must discover cleanly without failing.
	repo := filepath.Join(t.TempDir(), "unborn")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init", "-b", "main")
	info, err := Discover(ctx, repo)
	if err != nil {
		t.Fatalf("Discover unborn repo failed: %v", err)
	}
	if info.HeadSHA != "" || info.RepoID == "" || info.FallbackRepoID != info.RepoID {
		t.Fatalf("unexpected unborn RepoInfo: %+v", info)
	}

	// Unborn drift returns unknown gracefully.
	dUnborn := ComputeDrift(ctx, repo, "", "", []string{"main.go"})
	if dUnborn.Level != memory.FreshnessUnknown {
		t.Fatalf("expected unknown drift on unborn repo, got %+v", dUnborn)
	}

	// Make base commit, then branch and diverge.
	f := filepath.Join(repo, "app.go")
	if err := os.WriteFile(f, []byte("package app\n// base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: base")

	runGit(t, repo, "checkout", "-b", "feat/div")
	if err := os.WriteFile(f, []byte("package app\n// diverged branch edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: diverged edit")
	divSHA := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "main")
	if err := os.WriteFile(f, []byte("package app\n// main edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: main edit")
	mainSHA := runGit(t, repo, "rev-parse", "HEAD")

	dDiv := ComputeDrift(ctx, repo, divSHA, mainSHA, []string{"app.go"})
	if dDiv.Level != memory.FreshnessAging || !strings.Contains(dDiv.Note, "diverged branch") {
		t.Fatalf("expected diverged branch aging drift, got %+v", dDiv)
	}

	recent := RecentCommitFiles(ctx, repo, 1)
	if len(recent) != 1 || recent[0] != "app.go" {
		t.Fatalf("unexpected RecentCommitFiles: %v", recent)
	}
}
