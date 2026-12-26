package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestUnbornRepoMigrationOnFirstCommit(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "fresh-unborn")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Record a memory BEFORE the repository has any commit.
	svc1, err := Open(ctx, dir, "")
	if err != nil {
		t.Fatalf("Open unborn failed: %v", err)
	}
	res, err := svc1.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Keep binary dependency-free for single-file distribution",
		PathGlobs: []string{"main.go"},
	})
	if err != nil {
		t.Fatalf("Record on unborn failed: %v", err)
	}
	_ = svc1.Close()

	// Now create the repository's very first commit (changing canonical RepoID to root-commit SHA).
	gitExec(t, dir, "add", "-A")
	gitExec(t, dir, "commit", "-m", "chore: initial commit")

	// Re-opening must transparently migrate the pre-commit memory to the new RepoID.
	svc2, err := Open(ctx, dir, "")
	if err != nil {
		t.Fatalf("Open post-commit failed: %v", err)
	}
	defer svc2.Close()

	got, err := svc2.Get(ctx, res.Record.ID)
	if err != nil {
		t.Fatalf("pre-commit memory lost after first commit: %v", err)
	}
	if got.Summary != res.Record.Summary {
		t.Fatalf("unexpected migrated summary: %q", got.Summary)
	}
	recOut, err := svc2.Recall(ctx, RecallInput{Query: "single-file"})
	if err != nil || len(recOut.Records) != 1 {
		t.Fatalf("FTS recall after RepoID migration failed: out=%+v err=%v", recOut, err)
	}
}
