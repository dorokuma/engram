package service

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	if err := os.MkdirAll(filepath.Join(dir, "pkg", "auth"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "pkg", "auth", "token.go"), []byte("package auth\n// v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir, "add", "-A")
	gitExec(t, dir, "commit", "-m", "chore: init demo repo")
	return dir
}

func gitExec(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestServiceEndToEndWorkflow(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer svc.Close()

	// 1. Secret firewall blocks raw token by default.
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "Do not paste " + "ghp_" + "1234567890abcdefghij1234567890 here",
		PathGlobs: []string{"pkg/auth/**"},
	}); err == nil {
		t.Fatal("expected secret firewall to reject raw GitHub token")
	}

	// 2. Record valid invariant and verify duplicate guard.
	r1, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Token verification must use constant-time compare",
		Detail:    "Prevent timing side-channels on signature check",
		PathGlobs: []string{"pkg/auth/**"},
		Symbols:   []string{"VerifyToken"},
	})
	if err != nil {
		t.Fatalf("Record r1 failed: %v", err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Token verification must use constant-time compare",
		PathGlobs: []string{"pkg/auth/**"},
	}); err == nil {
		t.Fatal("expected duplicate active record to be rejected")
	}

	// 3. Auto-detect modified file in working tree on zero-arg Recall.
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte("package auth\n// dirty edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recOut, err := svc.Recall(ctx, RecallInput{MaxTokens: 500})
	if err != nil {
		t.Fatalf("Recall failed: %v", err)
	}
	if !recOut.InferredPaths || len(recOut.Records) != 1 || recOut.Records[0].Record.ID != r1.Record.ID {
		t.Fatalf("unexpected auto-detected recall: %+v", recOut)
	}

	// 4. Commit with Engram trailer and test ExtractCommit.
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "fix(auth): enforce clock skew window\n\nEngram-Pitfall: Reject JWT exp skew beyond 30s to avoid replay window")
	extracted, err := svc.ExtractCommit(ctx, "HEAD", false)
	if err != nil {
		t.Fatalf("ExtractCommit failed: %v", err)
	}
	if len(extracted) != 1 || extracted[0].Kind != memory.KindPitfall {
		t.Fatalf("expected 1 extracted pitfall, got %+v", extracted)
	}
	// Re-running ExtractCommit on same commit must be idempotent.
	extracted2, err := svc.ExtractCommit(ctx, "HEAD", false)
	if err != nil || len(extracted2) != 0 {
		t.Fatalf("expected idempotent re-extraction to create 0 records, got %d (err=%v)", len(extracted2), err)
	}

	// 5. Git Notes push + fresh DB pull round-trip.
	pushed, err := svc.SyncNotesPush(ctx)
	if err != nil || pushed != 2 {
		t.Fatalf("SyncNotesPush expected 2 records, got %d (err=%v)", pushed, err)
	}

	altDB := filepath.Join(t.TempDir(), "replica", "engram.db")
	svc2, err := Open(ctx, repoDir, altDB)
	if err != nil {
		t.Fatalf("Open replica failed: %v", err)
	}
	defer svc2.Close()

	stats, err := svc2.SyncNotesPull(ctx, false)
	if err != nil || stats.Imported != 2 || stats.Rejected != 0 {
		t.Fatalf("SyncNotesPull unexpected stats: %+v (err=%v)", stats, err)
	}
	// Second pull must skip all 2 idempotently.
	stats2, err := svc2.SyncNotesPull(ctx, false)
	if err != nil || stats2.Imported != 0 || stats2.Skipped != 2 {
		t.Fatalf("second SyncNotesPull expected 2 skipped, got %+v (err=%v)", stats2, err)
	}

	// 6. Export/Import JSONL round-trip.
	var buf bytes.Buffer
	exported, err := svc.ExportJSONL(ctx, &buf)
	if err != nil || exported != 2 {
		t.Fatalf("ExportJSONL expected 2, got %d (err=%v)", exported, err)
	}

	// 7. Audit detects aging on r1 after commit modified pkg/auth/token.go.
	rep, err := svc.Audit(ctx, false)
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if rep.TotalActive != 2 || rep.AgingCount != 1 || rep.FreshCount != 1 {
		t.Fatalf("unexpected audit counts: %+v", rep)
	}
}
