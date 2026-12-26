package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dorokuma/engram/internal/memory"
)

func TestTopTierFeaturesEndToEnd(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	// Write a real Go file with parseable AST functions.
	authFile := filepath.Join(repoDir, "pkg", "auth", "token.go")
	v1Code := `package auth

func VerifyToken(raw string) error {
	return nil
}

func ParseHeader(h string) string {
	return h
}
`
	if err := os.WriteFile(authFile, []byte(v1Code), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "feat(auth): add VerifyToken and ParseHeader")

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// 1. Record invariant with AST symbol anchoring!
	r1, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "VerifyToken must always run constant-time HMAC verification",
		Detail:    "Never compare token digests using == because it exposes timing side channels to remote attackers.",
		PathGlobs: []string{"pkg/auth/token.go"},
		Symbols:   []string{"VerifyToken", "ParseHeader"},
		Tags:      []string{"security", "crypto"},
	})
	if err != nil {
		t.Fatalf("record r1: %v", err)
	}
	if len(r1.Record.SymbolAnchors) != 2 {
		t.Fatalf("expected 2 captured AST symbol anchors, got %+v", r1.Record.SymbolAnchors)
	}

	// 2. Record an overlapping memory -> must trigger PotentialConflicts warning!
	r2, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "VerifyToken constant-time HMAC check uses sha256 digest",
		Detail:    "Switched from sha1 to sha256 for token signature verification",
		PathGlobs: []string{"pkg/auth/token.go"},
		Symbols:   []string{"VerifyToken"},
	})
	if err != nil {
		t.Fatalf("record r2: %v", err)
	}
	if len(r2.PotentialConflicts) == 0 || r2.PotentialConflicts[0].ExistingID != r1.Record.ID {
		t.Fatalf("expected conflict hint pointing to %s, got %+v", r1.Record.ID, r2.PotentialConflicts)
	}

	// 3. Link r2 -> r1 via relates_to and verify Graph traversal.
	edge, err := svc.Link(ctx, r2.Record.ID, memory.RelRelatesTo, r1.Record.ID, "sha256 decision refines invariant")
	if err != nil || edge.ID == "" {
		t.Fatalf("Link failed: edge=%+v err=%v", edge, err)
	}
	gOut, err := svc.Graph(ctx, r1.Record.ID, 2)
	if err != nil || len(gOut.Nodes) != 2 || len(gOut.Edges) != 1 {
		t.Fatalf("Graph unexpected: %+v err=%v", gOut, err)
	}

	// 4. Progressive disclosure: index uses far fewer tokens than full!
	idxOut, err := svc.Recall(ctx, RecallInput{Paths: []string{"pkg/auth/token.go"}, DetailLevel: memory.DetailIndex})
	fullOut, err2 := svc.Recall(ctx, RecallInput{Paths: []string{"pkg/auth/token.go"}, DetailLevel: memory.DetailFull})
	if err != nil || err2 != nil {
		t.Fatalf("progressive recall errors: %v / %v", err, err2)
	}
	if idxOut.UsedTokens >= fullOut.UsedTokens {
		t.Fatalf("expected index tokens (%d) < full tokens (%d)", idxOut.UsedTokens, fullOut.UsedTokens)
	}

	// 5. Prime briefing + Timeline + BatchGet.
	primeOut, err := svc.Prime(ctx, 450)
	if err != nil || primeOut.ActiveCount != 2 || len(primeOut.Highlights) == 0 {
		t.Fatalf("Prime unexpected: %+v err=%v", primeOut, err)
	}
	tl, err := svc.Timeline(ctx, TimelineInput{AnchorID: r1.Record.ID, Before: 2, After: 2})
	if err != nil || len(tl) != 2 {
		t.Fatalf("Timeline unexpected: len=%d err=%v", len(tl), err)
	}
	batch, err := svc.BatchGet(ctx, []string{r1.Record.ID, r2.Record.ID})
	if err != nil || len(batch) != 2 || len(batch[0].Edges) != 1 {
		t.Fatalf("BatchGet unexpected: %+v err=%v", batch, err)
	}

	// 6. Modify VerifyToken signature AND delete ParseHeader in working tree ->
	//    CheckDiff surfaces governing invariant AND Audit catches BOTH AST signature change & missing symbol!
	v2Code := `package auth

func VerifyToken(raw string, strict bool) error {
	return nil
}
`
	if err := os.WriteFile(authFile, []byte(v2Code), 0o644); err != nil {
		t.Fatal(err)
	}
	diffRep, err := svc.CheckDiff(ctx, CheckDiffInput{})
	if err != nil {
		t.Fatalf("CheckDiff failed: %v", err)
	}
	if len(diffRep.Invariants) != 1 || len(diffRep.ChangedFiles) != 1 {
		t.Fatalf("CheckDiff expected 1 invariant & 1 file, got %+v", diffRep)
	}

	auditRep, err := svc.Audit(ctx, false)
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if auditRep.SymbolDrifts < 1 || auditRep.StaleCount < 1 {
		t.Fatalf("expected AST symbol drift to flag stale, got %+v", auditRep)
	}

	// 7. Dual sync via .engram/ledger.jsonl round-trip (records + edges!).
	cnt, ledgerPath, err := svc.SyncLedgerPush(ctx)
	if err != nil || cnt != 2 || !strings.HasSuffix(ledgerPath, ".engram/ledger.jsonl") {
		t.Fatalf("SyncLedgerPush unexpected: cnt=%d path=%q err=%v", cnt, ledgerPath, err)
	}
	replicaDB := filepath.Join(t.TempDir(), "ledger-replica", "engram.db")
	svc2, err := Open(ctx, repoDir, replicaDB)
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	pullSt, err := svc2.SyncLedgerPull(ctx, false)
	if err != nil || pullSt.Imported != 2 || pullSt.EdgesImported != 1 {
		t.Fatalf("SyncLedgerPull expected 2 records + 1 edge, got %+v err=%v", pullSt, err)
	}

	// 8. Consolidate detects strictly-newer near-duplicate active records and supersedes older when apply=true.
	time.Sleep(1100 * time.Millisecond)
	r3, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "VerifyToken must always run constant-time HMAC verification check",
		Detail:    "Never compare token digests using == because it exposes timing side channels to remote attackers.",
		PathGlobs: []string{"pkg/auth/token.go"},
		Symbols:   []string{"VerifyToken"},
	})
	if err != nil {
		t.Fatalf("record near-dup: %v", err)
	}
	consDry, err := svc.Consolidate(ctx, false)
	if err != nil || len(consDry.DuplicatePairs) != 1 || consDry.DuplicatePairs[0].OlderID != r1.Record.ID || consDry.DuplicatePairs[0].NewerID != r3.Record.ID {
		t.Fatalf("expected Consolidate dry-run to pair older %s -> newer %s, got %+v err=%v", r1.Record.ID, r3.Record.ID, consDry, err)
	}
	consApply, err := svc.Consolidate(ctx, true)
	if err != nil || consApply.SupersededCount != 1 {
		t.Fatalf("expected Consolidate apply to supersede older duplicate, got %+v err=%v", consApply, err)
	}
	oldAfter, err := svc.Get(ctx, r1.Record.ID)
	if err != nil || oldAfter.Status != memory.StatusSuperseded || oldAfter.SupersededBy != r3.Record.ID {
		t.Fatalf("expected %s superseded by %s, got %+v err=%v", r1.Record.ID, r3.Record.ID, oldAfter, err)
	}

	// 9. Doctor reports healthy after --fix.
	docRep, err := svc.Doctor(ctx, true)
	if err != nil || !docRep.Healthy {
		t.Fatalf("expected Doctor --fix healthy=true, got %+v err=%v", docRep, err)
	}
}
