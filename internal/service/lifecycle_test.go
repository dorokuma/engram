package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dorokuma/engram/internal/memory"
)

func TestVerifyMergedDeadEndsTokenBudgetAndLWWSync(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	// Create a feature branch, record a dead_end on it, merge and delete the branch.
	gitExec(t, repoDir, "checkout", "-b", "feat/dead-path")
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte("package auth\n// branch commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "feat(auth): branch attempt")

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	deadRes, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDeadEnd,
		Summary:   "Avoid Redis Lua script here due to cluster slot hash tag mismatch",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatalf("record dead_end: %v", err)
	}

	// Merge feat/dead-path into main and delete the local feature branch.
	gitExec(t, repoDir, "checkout", "main")
	gitExec(t, repoDir, "merge", "--no-ff", "feat/dead-path", "-m", "chore: merge feat/dead-path")
	gitExec(t, repoDir, "branch", "-d", "feat/dead-path")

	// Record an invariant, then churn the file across 4 commits to trigger STALE drift.
	invRes, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Signing secret rotation must retain previous key for 15 minutes",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatalf("record invariant: %v", err)
	}

	for i := 1; i <= 4; i++ {
		content := fmt.Sprintf("package auth\n// revision %d\nconst Rev = %d\n", i, i)
		if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		gitExec(t, repoDir, "add", "-A")
		gitExec(t, repoDir, "commit", "-m", fmt.Sprintf("refactor(auth): revision %d", i))
	}

	// Audit should detect 1 stale invariant + 1 merged dead_end (even though branch ref was deleted!).
	rep, err := svc.Audit(ctx, false)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if rep.MergedDeadEnds != 1 {
		t.Fatalf("expected 1 merged dead_end, got %+v", rep)
	}
	if rep.StaleCount < 1 {
		t.Fatalf("expected stale count >= 1 after 4 commits, got %+v", rep)
	}

	// Auto-archive merged dead_end via Audit(true).
	rep2, err := svc.Audit(ctx, true)
	if err != nil {
		t.Fatalf("audit auto-archive: %v", err)
	}
	if len(rep2.AutoArchived) != 1 || rep2.AutoArchived[0] != deadRes.Record.ID {
		t.Fatalf("expected %s auto-archived, got %+v", deadRes.Record.ID, rep2.AutoArchived)
	}

	// Verify (re-anchor) the stale invariant -> should become fresh immediately.
	verified, err := svc.Verify(ctx, invRes.Record.ID)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if verified.CommitSHA == invRes.Record.CommitSHA {
		t.Fatalf("expected commit_sha to advance on verify")
	}
	rep3, err := svc.Audit(ctx, false)
	if err != nil {
		t.Fatalf("audit after verify: %v", err)
	}
	if rep3.FreshCount != 1 || rep3.StaleCount != 0 {
		t.Fatalf("expected 1 fresh and 0 stale after verify, got %+v", rep3)
	}

	// Token budget packing: insert 5 verbose memories and request a tight 120-token budget.
	for i := 0; i < 5; i++ {
		if _, err := svc.Record(ctx, RecordInput{
			Kind:      memory.KindDecision,
			Summary:   fmt.Sprintf("Architectural decision #%d for token verification subsystem", i),
			Detail:    "Detailed rationale explaining latency, memory allocation, key rotation, and backwards compatibility invariants across multiple deployment shards.",
			PathGlobs: []string{"pkg/auth/**"},
		}); err != nil {
			t.Fatalf("insert verbose #%d: %v", i, err)
		}
	}
	packed, err := svc.Recall(ctx, RecallInput{
		Paths:     []string{"pkg/auth/token.go"},
		MaxTokens: 120,
	})
	if err != nil {
		t.Fatalf("recall budgeted: %v", err)
	}
	if packed.OmittedCount == 0 || len(packed.Records) >= packed.TotalMatched {
		t.Fatalf("expected tight token budget to omit lower-ranked records: %+v", packed)
	}

	// Multi-machine LWW sync convergence via refs/notes/engram.
	if _, err := svc.SyncNotesPush(ctx); err != nil {
		t.Fatalf("push1: %v", err)
	}
	replicaDB := filepath.Join(t.TempDir(), "machine-b", "engram.db")
	svcB, err := Open(ctx, repoDir, replicaDB)
	if err != nil {
		t.Fatal(err)
	}
	defer svcB.Close()

	stPull1, err := svcB.SyncNotesPull(ctx, false)
	if err != nil || stPull1.Imported == 0 {
		t.Fatalf("machine-b initial pull failed: %+v err=%v", stPull1, err)
	}

	// Wait 1s so RFC3339 UpdatedAt strictly advances, archive invRes on machine B, push notes, pull on machine A.
	time.Sleep(1100 * time.Millisecond)
	if err := svcB.Archive(ctx, invRes.Record.ID); err != nil {
		t.Fatalf("machine-b archive: %v", err)
	}
	if _, err := svcB.SyncNotesPush(ctx); err != nil {
		t.Fatalf("machine-b push: %v", err)
	}
	stPullA, err := svc.SyncNotesPull(ctx, false)
	if err != nil || stPullA.Updated != 1 {
		t.Fatalf("machine-a expected 1 LWW updated record, got %+v err=%v", stPullA, err)
	}
	afterA, err := svc.Get(ctx, invRes.Record.ID)
	if err != nil || afterA.Status != memory.StatusArchived {
		t.Fatalf("machine-a failed to converge to archived status: %+v err=%v", afterA, err)
	}
}
