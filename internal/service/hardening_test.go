package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/store"
)

func syntheticGHPToken() string {
	return "ghp_" + "1234567890abcdefghij1234567890abcdef"
}

func syntheticPEMBlock() string {
	return "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtesthardblock\n-----END " + "RSA PRIVATE KEY-----"
}

type failingEmbedder struct {
	name string
}

func (f failingEmbedder) Name() string { return f.name }
func (f failingEmbedder) Dims() int    { return 1536 }
func (f failingEmbedder) Embed(context.Context, string) ([]float32, error) {
	return nil, errors.New("simulated remote embed outage")
}

// 1. [P0 #7-1 / #6-1] Secret firewall across Tags, Symbols, PathGlobs, BranchHint, ImportJSONL LWW, ExportJSONL, and Doctor (including edges).
func TestHardeningSecretFirewallCompleteness(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	tok := syntheticGHPToken()
	pem := syntheticPEMBlock()

	// Reject raw secrets in Tags, Symbols, PathGlobs, BranchHint.
	badInputs := []struct {
		name string
		in   RecordInput
	}{
		{"tags", RecordInput{Kind: memory.KindDecision, Summary: "Clean summary", PathGlobs: []string{"pkg/auth/token.go"}, Tags: []string{tok}}},
		{"symbols", RecordInput{Kind: memory.KindDecision, Summary: "Clean summary", PathGlobs: []string{"pkg/auth/token.go"}, Symbols: []string{tok}}},
		{"paths", RecordInput{Kind: memory.KindDecision, Summary: "Clean summary", PathGlobs: []string{"pkg/" + tok + ".go"}}},
		{"branch_hint", RecordInput{Kind: memory.KindDecision, Summary: "Clean summary", PathGlobs: []string{"pkg/auth/token.go"}, BranchHint: "feat/" + tok}},
		{"pem_in_tags_even_redact", RecordInput{Kind: memory.KindDecision, Summary: "Clean summary", PathGlobs: []string{"pkg/auth/token.go"}, Tags: []string{pem}, AllowRedact: true}},
	}
	for _, tc := range badInputs {
		if _, err := svc.Record(ctx, tc.in); err == nil {
			t.Fatalf("expected secret firewall to reject %s", tc.name)
		}
	}

	// AllowRedact=true redacts non-PEM secrets in Tags/BranchHint.
	res, err := svc.Record(ctx, RecordInput{
		Kind:        memory.KindDecision,
		Summary:     "Redacted metadata test",
		PathGlobs:   []string{"pkg/auth/token.go"},
		Tags:        []string{"tok=" + tok},
		BranchHint:  "feat/" + tok,
		AllowRedact: true,
	})
	if err != nil {
		t.Fatalf("expected AllowRedact=true to succeed: %v", err)
	}
	if strings.Contains(strings.Join(res.Record.Tags, " "), tok) || strings.Contains(res.Record.BranchHint, tok) {
		t.Fatalf("expected token to be redacted in tags/branch: %+v", res.Record)
	}

	// Seed a second clean record so we can test edge secrets & ExportJSONL zero-partial-leakage.
	res2, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "Second clean record",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// ImportJSONL must reject LWW updates containing secrets in Tags/Summary/BranchHint BEFORE MergeLifecycle.
	updatedRec := res.Record
	updatedRec.Tags = []string{tok}
	updatedRec.UpdatedAt = time.Now().UTC().Add(10 * time.Second).Truncate(time.Second)
	rawLine, err := json.Marshal(updatedRec)
	if err != nil {
		t.Fatal(err)
	}
	impSt, err := svc.ImportJSONL(ctx, bytes.NewReader(append(rawLine, '\n')), false)
	if err != nil {
		t.Fatalf("ImportJSONL error: %v", err)
	}
	if impSt.Rejected != 1 || impSt.Updated != 0 {
		t.Fatalf("expected secret-bearing LWW update to be rejected before MergeLifecycle, got %+v", impSt)
	}
	reloaded, err := svc.Get(ctx, res.Record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(reloaded.Tags, " "), tok) {
		t.Fatalf("secret bypassed firewall via LWW MergeLifecycle: %+v", reloaded.Tags)
	}

	// Bypass service and inject a raw secret directly into SQLite (tag on a record + note on an edge)
	// to verify ExportJSONL emits ZERO partial bytes AND Doctor flags BOTH the record and the edge!
	dirtyRec, err := svc.store.Insert(ctx, memory.Record{
		RepoID:    svc.repo.RepoID,
		Kind:      memory.KindDecision,
		Summary:   "Directly inserted record with secret tag",
		PathGlobs: []string{"pkg/auth/token.go"},
		Tags:      []string{tok},
	})
	if err != nil {
		t.Fatal(err)
	}
	dirtyEdge, err := svc.store.AddEdge(ctx, memory.Edge{
		RepoID:   svc.repo.RepoID,
		FromID:   res.Record.ID,
		ToID:     res2.Record.ID,
		Relation: memory.RelRelatesTo,
		Note:     "leaked " + tok,
	})
	if err != nil {
		t.Fatal(err)
	}

	// ExportJSONL must fail with ZERO bytes written to w (no partial leakage!).
	var exportBuf bytes.Buffer
	if _, err := svc.ExportJSONL(ctx, &exportBuf); err == nil {
		t.Fatal("expected ExportJSONL to fail on secret in tag/edge")
	}
	if exportBuf.Len() != 0 {
		t.Fatalf("expected zero partial bytes written on ExportJSONL firewall failure, got %d bytes", exportBuf.Len())
	}

	// Doctor must flag BOTH dirtyRec.ID and dirtyEdge.ID and mark Healthy=false.
	docRep, err := svc.Doctor(ctx, false)
	if err != nil {
		t.Fatalf("Doctor failed: %v", err)
	}
	if docRep.Healthy {
		t.Fatalf("expected Healthy=false when record tag and edge note contain secrets: %+v", docRep)
	}
	flagged := strings.Join(docRep.SecretFlaggedIDs, ",")
	if !strings.Contains(flagged, dirtyRec.ID) || !strings.Contains(flagged, dirtyEdge.ID) {
		t.Fatalf("expected Doctor to flag both %s and %s, got %v", dirtyRec.ID, dirtyEdge.ID, docRep.SecretFlaggedIDs)
	}
}

// 2. [P0 #7-3 / #6-6] Rune-safe UTF-8 truncation in FormatRecordCardAt.
func TestHardeningUTF8RuneSafeTruncation(t *testing.T) {
	cjkDetail := "SQLite WAL 模式说明：" + strings.Repeat("中文核心模块架构不变量保护规则", 20)
	card := FormatRecordCardAt(memory.ScoredRecord{
		Record: memory.Record{
			ID:        "mem_utf8test",
			Kind:      memory.KindInvariant,
			Summary:   "UTF-8 truncation test",
			Detail:    cjkDetail,
			PathGlobs: []string{"pkg/auth/token.go"},
		},
		Drift: memory.DriftInfo{Level: memory.FreshnessFresh},
	}, memory.DetailSummary)

	if !utf8.ValidString(card) {
		t.Fatalf("FormatRecordCardAt produced invalid UTF-8 bytes: %q", card)
	}
	if !strings.Contains(card, "...") {
		t.Fatalf("expected truncated summary detail with ellipsis, got:\n%s", card)
	}
}

// 3. [P0 #7-4] Segment-aware overlappingPaths + strictly guarded Consolidate.
func TestHardeningOverlappingPathsAndSafeConsolidate(t *testing.T) {
	// Segment boundary & glob accuracy tests.
	if pathsOverlap([]string{"internal/store_v2/db.go"}, []string{"internal/store"}) {
		t.Fatal("internal/store_v2/db.go must NOT overlap internal/store")
	}
	if pathsOverlap([]string{"internal/store_v2/db.go"}, []string{"internal/store/**"}) {
		t.Fatal("internal/store_v2/db.go must NOT overlap internal/store/**")
	}
	if pathsOverlap([]string{"a.go.bak"}, []string{"a.go"}) {
		t.Fatal("a.go.bak must NOT overlap a.go")
	}
	if pathsOverlap([]string{""}, []string{"a.go"}) {
		t.Fatal("empty string must NOT overlap a.go")
	}
	if !pathsOverlap([]string{"internal/**/*.go"}, []string{"internal/store/sqlite.go"}) {
		t.Fatal("internal/**/*.go MUST overlap internal/store/sqlite.go")
	}
	if !pathsOverlap([]string{"*"}, []string{"main.go"}) {
		t.Fatal("* MUST overlap main.go")
	}
	if pathsOverlap([]string{"*"}, []string{"pkg/main.go"}) {
		t.Fatal("* must NOT overlap pkg/main.go")
	}
	if pathsSubsumes([]string{"pkg/auth/token.go"}, []string{"pkg/auth/**"}) {
		t.Fatal("narrower pkg/auth/token.go must NOT subsume broader pkg/auth/**")
	}
	if !pathsSubsumes([]string{"pkg/auth/**"}, []string{"pkg/auth/token.go"}) {
		t.Fatal("broader pkg/auth/** MUST subsume pkg/auth/token.go")
	}

	ctx := context.Background()
	repoDir := initTestRepo(t)
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Test A: Equal-second timestamps must NEVER flip / auto-supersede.
	_, err = svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "HTTP client timeout must always be enforced on outbound requests",
		Detail:    "All outbound HTTP calls require strict context timeout bounds.",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "HTTP client timeout must always be enforced on outbound requests now",
		Detail:    "All outbound HTTP calls require strict context timeout bounds.",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	repTie, err := svc.Consolidate(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if repTie.SupersededCount != 0 || len(repTie.DuplicatePairs) != 0 {
		t.Fatalf("expected equal-second records to be refused from auto-supersede, got %+v", repTie)
	}

	// Wait 1.1s so subsequent records have strictly newer timestamps.
	time.Sleep(1100 * time.Millisecond)

	// Test B: Negation flip ("must" vs "must not") must NOT auto-supersede even with high similarity and newer timestamp.
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "HTTP client timeout must not be enforced on outbound requests",
		Detail:    "All outbound HTTP calls require strict context timeout bounds.",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}

	// Test C: Antonym pair ("read" vs "write") and numeric change ("5s" vs "30s") must NOT auto-supersede.
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "HTTP client read timeout must be 5s for auth backend",
		PathGlobs: []string{"pkg/auth/**"},
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "HTTP client write timeout must be 5s for auth backend",
		PathGlobs: []string{"pkg/auth/**"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "HTTP client read timeout must be 30s for auth backend",
		PathGlobs: []string{"pkg/auth/**"},
	}); err != nil {
		t.Fatal(err)
	}

	// Test D: Narrower newer path must NOT supersede broader older path.
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Auth subsystem uses constant time comparison for HMAC signatures",
		Detail:    "Prevents timing side channel attacks across token verification handlers.",
		PathGlobs: []string{"pkg/auth/**"},
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Auth subsystem uses constant time comparison for HMAC signatures v2",
		Detail:    "Prevents timing side channel attacks across token verification handlers.",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}

	repGuard, err := svc.Consolidate(ctx, true)
	if err != nil {
		t.Fatalf("Consolidate failed: %v", err)
	}
	if repGuard.SupersededCount != 0 || len(repGuard.DuplicatePairs) != 0 {
		t.Fatalf("expected all guarded pairs (negation, antonym, numeric, narrower-path) to be preserved, got %+v", repGuard)
	}

	// Test E: Dry-run vs apply parity for merged dead_ends (merged dead_ends excluded from DuplicatePairs in dry-run!).
	gitExec(t, repoDir, "checkout", "-b", "feat/merged-dead")
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte("package auth\n// dead branch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "feat: branch commit")
	svc.RefreshGit(ctx)
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDeadEnd,
		Summary:   "Do not use experimental session cache pool for auth verification",
		Detail:    "Caused lock contention under concurrent token bursts.",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDeadEnd,
		Summary:   "Do not use experimental session cache pool for auth verification v2",
		Detail:    "Caused lock contention under concurrent token bursts.",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "checkout", "main")
	gitExec(t, repoDir, "merge", "--no-ff", "feat/merged-dead", "-m", "chore: merge feat/merged-dead")
	gitExec(t, repoDir, "branch", "-d", "feat/merged-dead")

	dryMerged, err := svc.Consolidate(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dryMerged.MergedDeadEnds) != 2 || len(dryMerged.DuplicatePairs) != 0 {
		t.Fatalf("expected dry-run to mark merged dead_ends in archivedSet and not list them in DuplicatePairs: %+v", dryMerged)
	}
	applyMerged, err := svc.Consolidate(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if applyMerged.ArchivedCount != 2 || applyMerged.SupersededCount != 0 {
		t.Fatalf("expected apply to match dry-run (archived=2, superseded=0): %+v", applyMerged)
	}
}

// 4. [P1 #7-5 & #7-11] Prime repo-wide fallback, global StaleCount, accurate token budgets, and OmittedByLimit vs OmittedByBudget.
func TestHardeningPrimeFallbackStaleCountAndTokenBudgets(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Record an invariant on pkg/auth/**, then churn pkg/auth/token.go across 4 commits so it becomes STALE.
	_, err = svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Constant-time HMAC verification invariant",
		Detail:    "Never compare digests with == operator.",
		PathGlobs: []string{"pkg/auth/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte(fmt.Sprintf("package auth\nconst V = %d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		gitExec(t, repoDir, "add", "-A")
		gitExec(t, repoDir, "commit", "-m", fmt.Sprintf("chore: churn %d", i))
	}

	// Edit an unrelated file README.md so dirty working tree has NO matching path memories.
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Unrelated\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Prime must fall back repo-wide (DisablePathInference: true) and surface the pkg/auth invariant AND StaleCount=1!
	primeOut, err := svc.Prime(ctx, 450)
	if err != nil {
		t.Fatalf("Prime failed: %v", err)
	}
	if primeOut.ActiveCount != 1 || primeOut.StaleCount != 1 || len(primeOut.Highlights) != 1 {
		t.Fatalf("expected Prime repo-wide fallback + StaleCount=1, got %+v", primeOut)
	}

	// Tight Prime budget (maxTokens=100) must stay strictly <= 100 tokens (no 80 floor overshoot).
	medPrime, err := svc.Prime(ctx, 100)
	if err != nil {
		t.Fatalf("100-token Prime failed: %v", err)
	}
	if medPrime.UsedTokens > 100 {
		t.Fatalf("expected Prime(100) UsedTokens <= 100, got %d\n%s", medPrime.UsedTokens, FormatPrimeMarkdown(medPrime))
	}

	// Tight Prime budget (maxTokens=60, smaller than framing): must NOT apply 80 floor and FormatPrimeMarkdown must NOT say "No active memories recorded ... yet".
	tightPrime, err := svc.Prime(ctx, 60)
	if err != nil {
		t.Fatalf("tight Prime failed: %v", err)
	}
	if len(tightPrime.Highlights) != 0 {
		t.Fatalf("expected 0 highlights under tiny 60-token budget, got %d", len(tightPrime.Highlights))
	}
	tightMD := FormatPrimeMarkdown(tightPrime)
	if strings.Contains(tightMD, "No active memories recorded for this repository yet") {
		t.Fatalf("FormatPrimeMarkdown misreported empty repo when ActiveCount=%d:\n%s", tightPrime.ActiveCount, tightMD)
	}

	// Recall: distinguish OmittedByLimit vs OmittedByBudget, and keep actual Markdown tokens <= MaxTokens even with 20 target paths!
	for i := 0; i < 4; i++ {
		if _, err := svc.Record(ctx, RecordInput{
			Kind:      memory.KindDecision,
			Summary:   fmt.Sprintf("Decision #%d on auth subsystem", i),
			Detail:    "Detailed engineering rationale covering concurrency, retries, and latency budgets.",
			PathGlobs: []string{"pkg/auth/**"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	limitOut, err := svc.Recall(ctx, RecallInput{
		Paths:     []string{"pkg/auth/token.go"},
		Limit:     2,
		MaxTokens: 2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if limitOut.OmittedByLimit != 3 || limitOut.OmittedByBudget != 0 {
		t.Fatalf("expected OmittedByLimit=3, OmittedByBudget=0, got %+v", limitOut)
	}
	limitMD := FormatRecallMarkdown(limitOut)
	if strings.Contains(limitMD, "token budget") || !strings.Contains(limitMD, "due to limit") {
		t.Fatalf("expected FormatRecallMarkdown to cite limit, not token budget:\n%s", limitMD)
	}

	manyPaths := make([]string, 20)
	for i := range manyPaths {
		manyPaths[i] = fmt.Sprintf("pkg/auth/very_long_module_name_number_%02d.go", i)
	}
	manyPaths[0] = "pkg/auth/token.go"
	budgetOut, err := svc.Recall(ctx, RecallInput{
		Paths:     manyPaths,
		MaxTokens: 120,
	})
	if err != nil {
		t.Fatal(err)
	}
	if budgetOut.OmittedByBudget == 0 {
		t.Fatalf("expected OmittedByBudget > 0 under tight 120-token budget, got %+v", budgetOut)
	}
	actualToks := memory.EstimateTokens(FormatRecallMarkdown(budgetOut))
	if actualToks > 130 { // exact accounting within header framing
		t.Fatalf("Recall with 20 paths overshot 120-token budget: actual=%d reported=%d\n%s",
			actualToks, budgetOut.UsedTokens, FormatRecallMarkdown(budgetOut))
	}
}

// 5. [P1 #7-6 & P2 #7-14] Atomic Record + pre-validation (confidence, path traversal, supersedes_id, order-insensitive sameStrings).
func TestHardeningRecordValidationAndAtomicSupersede(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Reject NaN, Inf, negative, and >1 confidence.
	for _, c := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.5, 1.5} {
		if _, err := svc.Record(ctx, RecordInput{
			Kind:       memory.KindDecision,
			Summary:    "Bad confidence",
			PathGlobs:  []string{"pkg/auth/token.go"},
			Confidence: c,
		}); err == nil {
			t.Fatalf("expected confidence=%v to be rejected", c)
		}
	}

	// Reject path traversal and leading slash before CaptureAnchors.
	for _, badPath := range []string{"../outside.go", "/etc/passwd", "pkg/../../outside.go"} {
		if _, err := svc.Record(ctx, RecordInput{
			Kind:      memory.KindDecision,
			Summary:   "Bad path",
			PathGlobs: []string{badPath},
			Symbols:   []string{"SecretFunc"},
		}); err == nil {
			t.Fatalf("expected bad path %q to be rejected", badPath)
		}
	}

	// Invalid SupersedesID must fail atomically with ZERO partial record persisted!
	if _, err := svc.Record(ctx, RecordInput{
		Kind:         memory.KindDecision,
		Summary:      "Atomic supersede rollback test",
		PathGlobs:    []string{"pkg/auth/token.go"},
		SupersedesID: "mem_nonexistent",
	}); err == nil {
		t.Fatal("expected nonexistent supersedes_id to fail")
	}
	recs, err := svc.List(ctx, store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("expected zero orphaned records after failed SupersedesID, got %d", len(recs))
	}

	// Order-insensitive duplicate detection on PathGlobs.
	r1, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Multi-path decision",
		PathGlobs: []string{"a.go", "b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Multi-path decision",
		PathGlobs: []string{"b.go", "a.go"},
	}); err == nil {
		t.Fatal("expected duplicate detection to ignore path order")
	}

	// Valid atomic InsertAndSupersede succeeds and marks r1 superseded.
	r2, err := svc.Record(ctx, RecordInput{
		Kind:         memory.KindDecision,
		Summary:      "Replacement multi-path decision",
		PathGlobs:    []string{"a.go", "b.go"},
		SupersedesID: r1.Record.ID,
	})
	if err != nil {
		t.Fatalf("atomic InsertAndSupersede failed: %v", err)
	}
	oldAfter, err := svc.Get(ctx, r1.Record.ID)
	if err != nil || oldAfter.Status != memory.StatusSuperseded || oldAfter.SupersededBy != r2.Record.ID {
		t.Fatalf("expected r1 superseded by r2, got %+v err=%v", oldAfter, err)
	}
}

// 6. [P1 #7-7 & P2 #7-18] FallbackEmbedder model attribution, >4 MiB JSONL import, cross-note SyncNotesPull edges, SyncNotesPush merge+prune.
func TestHardeningEmbedFallbackImportAndNotesSync(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Test FallbackEmbedder: primary fails -> vector MUST be attributed to local-hash model, NOT primary model!
	localEmb := embed.NewLocalHash(embed.DefaultLocalDims)
	svc.embedder = &embed.FallbackEmbedder{
		Primary:  failingEmbedder{name: "http:broken-primary"},
		Fallback: localEmb,
	}
	r1, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Fallback embedder attribution check",
		PathGlobs: []string{"pkg/auth/token.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	primVecs, err := svc.store.ListVectors(ctx, svc.repo.RepoID, "http:broken-primary")
	if err != nil || len(primVecs) != 0 {
		t.Fatalf("expected 0 vectors poisoned under failing primary model, got %d err=%v", len(primVecs), err)
	}
	localVecs, err := svc.store.ListVectors(ctx, svc.repo.RepoID, localEmb.Name())
	if err != nil || len(localVecs) != 1 {
		t.Fatalf("expected 1 vector cleanly attributed to %s, got %d err=%v", localEmb.Name(), len(localVecs), err)
	}
	// Recall must query using the fallback model returned by EmbedWithModel.
	recOut, err := svc.Recall(ctx, RecallInput{Query: "attribution"})
	if err != nil || len(recOut.Records) != 1 {
		t.Fatalf("expected Recall with FallbackEmbedder to match record, got %+v err=%v", recOut, err)
	}

	// Restore default local embedder for sync tests.
	svc.embedder = localEmb

	// Test ImportJSONL with a line > 4 MiB (no bufio.Scanner crash) + full LWW merge (SymbolAnchors/Confidence/Summary + vector refresh) + AddEdge rejection + idempotent edge counting.
	bigRec := memory.Record{
		ID:        "mem_bigline01",
		RepoID:    svc.repo.RepoID,
		Kind:      memory.KindDecision,
		Status:    memory.StatusActive,
		Summary:   "Large detail line test",
		Detail:    strings.Repeat("x", 16*1024),
		PathGlobs: []string{"pkg/auth/token.go"},
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	rawBig, err := json.Marshal(bigRec)
	if err != nil {
		t.Fatal(err)
	}
	// Pad valid JSON line past 4 MiB (exceeding bufio.Scanner's former 4 MiB token limit) without triggering slow 4 MiB hashing.
	bigLine := append(append([]byte(nil), rawBig[:len(rawBig)-1]...), bytes.Repeat([]byte(" "), 4*1024*1024+1024)...)
	bigLine = append(bigLine, '}')
	danglingEdgeLine, err := json.Marshal(edgeLine{
		Type: "edge",
		Edge: memory.Edge{
			ID:       "edg_dangling",
			FromID:   "mem_bigline01",
			ToID:     "mem_does_not_exist",
			Relation: memory.RelRelatesTo,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	goodEdgeLine, err := json.Marshal(edgeLine{
		Type: "edge",
		Edge: memory.Edge{
			ID:       "edg_good01",
			FromID:   "mem_bigline01",
			ToID:     r1.Record.ID,
			Relation: memory.RelDependsOn,
			Note:     "depends on invariant",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload bytes.Buffer
	payload.Write(bigLine)
	payload.WriteByte('\n')
	payload.Write(danglingEdgeLine)
	payload.WriteByte('\n')
	payload.Write(goodEdgeLine)
	payload.WriteByte('\n')

	st1, err := svc.ImportJSONL(ctx, bytes.NewReader(payload.Bytes()), false)
	if err != nil {
		t.Fatalf("ImportJSONL >4MiB failed: %v", err)
	}
	if st1.Imported != 1 || st1.EdgesImported != 1 || st1.Rejected != 1 {
		t.Fatalf("unexpected import stats (expected imported=1 edges=1 rejected=1): %+v", st1)
	}
	// Re-importing identical valid edge must NOT inflate EdgesImported.
	st2, err := svc.ImportJSONL(ctx, bytes.NewReader(append(goodEdgeLine, '\n')), false)
	if err != nil {
		t.Fatal(err)
	}
	if st2.EdgesImported != 0 || st2.Skipped != 1 {
		t.Fatalf("expected idempotent re-import of identical edge to skip (EdgesImported=0, Skipped=1), got %+v", st2)
	}

	// Verify LWW merge updates SymbolAnchors, Confidence, Summary, AND refreshes vector in SQLite!
	vecsBefore, err := svc.store.ListVectors(ctx, svc.repo.RepoID, localEmb.Name())
	if err != nil {
		t.Fatal(err)
	}
	lwwRec := bigRec
	lwwRec.Summary = "Updated LWW summary with refreshed anchor"
	lwwRec.Detail = "Completely rewritten detail for fresh vector embedding"
	lwwRec.Confidence = 0.85
	lwwRec.SymbolAnchors = []memory.SymbolAnchor{{Path: "pkg/auth/token.go", Symbol: "VerifyToken", Kind: "func", SigHash: "abc123"}}
	lwwRec.UpdatedAt = bigRec.UpdatedAt.Add(15 * time.Second)
	rawLWW, err := json.Marshal(lwwRec)
	if err != nil {
		t.Fatal(err)
	}
	stLWW, err := svc.ImportJSONL(ctx, bytes.NewReader(append(rawLWW, '\n')), false)
	if err != nil || stLWW.Updated != 1 {
		t.Fatalf("expected LWW update=1, got %+v err=%v", stLWW, err)
	}
	gotLWW, err := svc.Get(ctx, bigRec.ID)
	if err != nil || gotLWW.Summary != lwwRec.Summary || gotLWW.Confidence != 0.85 || len(gotLWW.SymbolAnchors) != 1 || gotLWW.SymbolAnchors[0].SigHash != "abc123" {
		t.Fatalf("LWW merge failed to update full fields: got=%+v err=%v", gotLWW, err)
	}
	vecsAfter, err := svc.store.ListVectors(ctx, svc.repo.RepoID, localEmb.Name())
	if err != nil {
		t.Fatal(err)
	}
	if embed.CosineSimilarity(vecsBefore[bigRec.ID], vecsAfter[bigRec.ID]) > 0.99 {
		t.Fatalf("expected vector to be refreshed after LWW content change")
	}

	// Test two-pass cross-note SyncNotesPull + SyncNotesPush concurrent merge & pruning!
	commit1 := gitExec(t, repoDir, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte("package auth\n// commit 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "chore: commit 2")
	commit2 := gitExec(t, repoDir, "rev-parse", "HEAD")

	// Write note on commit1 containing record A AND an edge A -> B, while commit2 contains record B!
	recA := memory.Record{
		ID: "mem_note_a", RepoID: svc.repo.RepoID, Kind: memory.KindDecision, Status: memory.StatusActive,
		Summary: "Note A record", PathGlobs: []string{"pkg/auth/token.go"},
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	recB := memory.Record{
		ID: "mem_note_b", RepoID: svc.repo.RepoID, Kind: memory.KindPitfall, Status: memory.StatusActive,
		Summary: "Note B record", PathGlobs: []string{"pkg/auth/token.go"},
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	edgeAB := edgeLine{
		Type: "edge",
		Edge: memory.Edge{ID: "edg_crossnote", FromID: "mem_note_a", ToID: "mem_note_b", Relation: memory.RelRelatesTo, Note: "cross-note link"},
	}
	rawA, _ := json.Marshal(recA)
	rawB, _ := json.Marshal(recB)
	rawE, _ := json.Marshal(edgeAB)
	note1 := append(append(rawA, '\n'), append(rawE, '\n')...)
	note2 := append(rawB, '\n')

	if err := gitctx.WriteNotesLedger(ctx, repoDir, commit1, note1); err != nil {
		t.Fatal(err)
	}
	if err := gitctx.WriteNotesLedger(ctx, repoDir, commit2, note2); err != nil {
		t.Fatal(err)
	}

	replicaDB := filepath.Join(t.TempDir(), "notes-replica", "engram.db")
	repSvc, err := Open(ctx, repoDir, replicaDB)
	if err != nil {
		t.Fatal(err)
	}
	defer repSvc.Close()

	pullStats, err := repSvc.SyncNotesPull(ctx, false)
	if err != nil {
		t.Fatalf("SyncNotesPull failed: %v", err)
	}
	if pullStats.Imported != 2 || pullStats.EdgesImported != 1 || pullStats.Rejected != 0 {
		t.Fatalf("expected two-pass cross-note pull (imported=2, edges=1, rejected=0), got %+v", pullStats)
	}

	// SyncNotesPush from another DB on same HEAD must merge existing notes (not clobber!) AND prune commit1's superseded note.
	dev2DB := filepath.Join(t.TempDir(), "dev2", "engram.db")
	dev2Svc, err := Open(ctx, repoDir, dev2DB)
	if err != nil {
		t.Fatal(err)
	}
	defer dev2Svc.Close()
	if _, err := dev2Svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Dev2 concurrent record on HEAD",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}
	pushed, err := dev2Svc.SyncNotesPush(ctx)
	if err != nil {
		t.Fatalf("SyncNotesPush failed: %v", err)
	}
	if pushed != 3 {
		t.Fatalf("expected SyncNotesPush to merge existing 2 records + 1 local = 3 records, got %d", pushed)
	}
	notesList := gitExec(t, repoDir, "notes", "--ref="+gitctx.NotesRef, "list")
	lines := strings.Split(strings.TrimSpace(notesList), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected superseded notes to be pruned to 1 canonical snapshot on HEAD, got %d:\n%s", len(lines), notesList)
	}
}

// 7. [P1 #7-9 / #6-8] OpenReadOnly, DoctorAt permission preservation, corrupt DB handling, and Doctor error propagation.
func TestHardeningOpenReadOnlyAndDoctorAt(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	// Initialize DB and close cleanly.
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Doctor permission test",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}
	dbPath := svc.DBPath()
	dbDir := filepath.Dir(dbPath)
	_ = svc.Close()

	// Healthy DB opened via OpenReadOnly must report Healthy=true.
	roSvc, err := OpenReadOnly(ctx, repoDir, "")
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	repHealthy, err := roSvc.Doctor(ctx, false)
	_ = roSvc.Close()
	if err != nil || !repHealthy.Healthy {
		t.Fatalf("expected healthy DB via OpenReadOnly, got rep=%+v err=%v", repHealthy, err)
	}

	// Loosen permissions to 0755/0644 -> DoctorAt(..., false) must report unhealthy WITHOUT mutating permissions!
	if err := os.Chmod(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	repLoose, err := DoctorAt(ctx, repoDir, "", false)
	if err != nil {
		t.Fatalf("DoctorAt(false) failed: %v", err)
	}
	if repLoose.Healthy || repLoose.Integrity.DirModeOK || repLoose.Integrity.FileModeOK {
		t.Fatalf("expected DoctorAt(false) to detect loose 0755/0644 perms, got %+v", repLoose)
	}
	if fi, err := os.Stat(dbDir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("DoctorAt(false) mutated dir mode: %v (err=%v)", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(dbPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("DoctorAt(false) mutated file mode: %v (err=%v)", fi.Mode().Perm(), err)
	}

	// DoctorAt(..., true) must detect real pre-repair permissions, repair them, and set RepairedPermissions=true!
	repFixed, err := DoctorAt(ctx, repoDir, "", true)
	if err != nil {
		t.Fatalf("DoctorAt(true) failed: %v", err)
	}
	if !repFixed.Healthy || !repFixed.RepairedPermissions || !repFixed.Integrity.DirModeOK || !repFixed.Integrity.FileModeOK {
		t.Fatalf("expected DoctorAt(true) to repair permissions and become healthy, got %+v", repFixed)
	}

	// Corrupt DB file -> DoctorAt must return structured Healthy=false, SQLiteIntegrityOK=false (not crash with nil report).
	if err := os.WriteFile(dbPath, []byte("not a valid sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	repCorrupt, err := DoctorAt(ctx, repoDir, "", false)
	if err != nil {
		t.Fatalf("expected DoctorAt(false) on corrupt DB to return structured report, got err=%v", err)
	}
	if repCorrupt.Healthy || repCorrupt.Integrity.SQLiteIntegrityOK || repCorrupt.Integrity.IntegrityMessage == "" {
		t.Fatalf("expected unhealthy SQLiteIntegrityOK=false on corrupt DB, got %+v", repCorrupt)
	}

	// Canceled context must propagate error instead of returning Healthy=true.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := DoctorAt(canceledCtx, repoDir, "", false); err == nil {
		t.Fatal("expected canceled context to propagate error from DoctorAt")
	}

	// Custom --db inside a pre-existing unmanaged 0755 directory must:
	// 1. keep the parent dir at 0755 (never chmodding unmanaged dirs),
	// 2. repair loose 0644 DB/sidecar permissions to 0600 on fix=true,
	// 3. report Healthy=true both on fix=true and subsequent fix=false (without spurious RepairedPermissions=true),
	// while explicit --db pointing to the managed <git-common-dir>/engram/engram.db still enforces 0700.
	unmanagedDir := filepath.Join(t.TempDir(), "shared-0755")
	if err := os.MkdirAll(unmanagedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unmanagedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customDB := filepath.Join(unmanagedDir, "custom.db")
	customSvc, err := Open(ctx, repoDir, customDB)
	if err != nil {
		t.Fatalf("Open custom DB in 0755 dir failed: %v", err)
	}
	if _, err := customSvc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Custom DB unmanaged parent dir test",
		PathGlobs: []string{"pkg/auth/token.go"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = customSvc.Close()

	if fi, err := os.Stat(unmanagedDir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected Open to preserve unmanaged dir mode 0755, got %v (err=%v)", fi.Mode().Perm(), err)
	}

	// Loosen custom DB file mode to 0644 -> DoctorAt(false) must report unhealthy without mutating.
	if err := os.Chmod(customDB, 0o644); err != nil {
		t.Fatal(err)
	}
	repCustomLoose, err := DoctorAt(ctx, repoDir, customDB, false)
	if err != nil {
		t.Fatalf("DoctorAt(false) on loose custom DB failed: %v", err)
	}
	if repCustomLoose.Healthy || repCustomLoose.Integrity.FileModeOK {
		t.Fatalf("expected DoctorAt(false) to flag loose 0644 custom DB, got %+v", repCustomLoose)
	}
	if fi, err := os.Stat(customDB); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("DoctorAt(false) mutated custom DB mode to %v", fi.Mode().Perm())
	}

	// DoctorAt(true) repairs custom DB to 0600, leaves unmanagedDir at 0755, and reports Healthy=true.
	repCustomFixed, err := DoctorAt(ctx, repoDir, customDB, true)
	if err != nil {
		t.Fatalf("DoctorAt(true) on custom DB failed: %v", err)
	}
	if !repCustomFixed.Healthy || !repCustomFixed.RepairedPermissions || !repCustomFixed.Integrity.FileModeOK || !repCustomFixed.Integrity.SidecarModeOK {
		t.Fatalf("expected DoctorAt(true) on custom DB to repair file perms and report Healthy=true, got %+v", repCustomFixed)
	}
	if fi, err := os.Stat(unmanagedDir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("DoctorAt(true) unexpectedly mutated unmanaged dir mode to %v", fi.Mode().Perm())
	}
	if fi, err := os.Stat(customDB); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected custom DB repaired to 0600, got %v", fi.Mode().Perm())
	}

	// Subsequent DoctorAt(false) and DoctorAt(true) on healthy custom DB stay Healthy=true with no spurious repair.
	repCustomAfterRO, err := DoctorAt(ctx, repoDir, customDB, false)
	if err != nil || !repCustomAfterRO.Healthy {
		t.Fatalf("expected subsequent DoctorAt(false) on custom DB Healthy=true, got %+v err=%v", repCustomAfterRO, err)
	}
	repCustomAfterFix, err := DoctorAt(ctx, repoDir, customDB, true)
	if err != nil || !repCustomAfterFix.Healthy || repCustomAfterFix.RepairedPermissions {
		t.Fatalf("expected subsequent DoctorAt(true) on healthy custom DB Healthy=true and RepairedPermissions=false, got %+v err=%v", repCustomAfterFix, err)
	}

	// Explicit --db pointing to the managed <git-common-dir>/engram/engram.db MUST still enforce dir 0700!
	repoManaged := initTestRepo(t)
	mSvc, err := Open(ctx, repoManaged, "")
	if err != nil {
		t.Fatal(err)
	}
	managedPath := mSvc.DBPath()
	managedDir := filepath.Dir(managedPath)
	_ = mSvc.Close()
	if err := os.Chmod(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	repManagedExplicit, err := DoctorAt(ctx, repoManaged, managedPath, false)
	if err != nil {
		t.Fatalf("DoctorAt(false) on explicit managed DB failed: %v", err)
	}
	if repManagedExplicit.Healthy || repManagedExplicit.Integrity.DirModeOK {
		t.Fatalf("expected explicit --db targeting managed .git/engram to still enforce 0700 dir mode, got %+v", repManagedExplicit)
	}
}

// 8. [P1 #7-10] Open & RefreshGit unborn RepoID migration with dbOverride + PersistRepoID.
func TestHardeningUnbornMigrationWithDBOverrideAndRefreshGit(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "unborn-override")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	customDB := filepath.Join(t.TempDir(), "custom-store", "engram.db")
	svc1, err := Open(ctx, dir, customDB)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc1.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Pre-commit memory stored in custom --db override",
		PathGlobs: []string{"main.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = svc1.Close()

	// Make first commit -> RepoID switches from FallbackRepoID to root-commit SHA.
	gitExec(t, dir, "add", "-A")
	gitExec(t, dir, "commit", "-m", "chore: initial commit")

	// Reopening with custom --db override MUST migrate FallbackRepoID -> RepoID!
	svc2, err := Open(ctx, dir, customDB)
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	if _, err := svc2.Get(ctx, res.Record.ID); err != nil {
		t.Fatalf("expected unborn memory in --db override to migrate on first commit: %v", err)
	}

	// Managed DB open MUST persist canonical repo_id at <CommonDir>/engram/repo_id.
	managedSvc, err := Open(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := gitctx.ReadPersistedRepoID(managedSvc.Repo().CommonDir)
	_ = managedSvc.Close()
	if err != nil || persisted != managedSvc.Repo().RepoID {
		t.Fatalf("expected canonical repo_id %q persisted on managed Open, got %q err=%v", managedSvc.Repo().RepoID, persisted, err)
	}

	// RefreshGit on a read-only handle (where MigrateRepoID fails) MUST NOT advance s.repo.RepoID.
	dir2 := filepath.Join(t.TempDir(), "unborn-ro-refresh")
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir2, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir2, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rwSvc, err := Open(ctx, dir2, "")
	if err != nil {
		t.Fatal(err)
	}
	rUnborn, err := rwSvc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Unborn record before read-only RefreshGit",
		PathGlobs: []string{"main.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rwSvc.Close()

	roSvc, err := OpenReadOnly(ctx, dir2, "")
	if err != nil {
		t.Fatal(err)
	}
	defer roSvc.Close()
	origRepoID := roSvc.Repo().RepoID

	gitExec(t, dir2, "add", "-A")
	gitExec(t, dir2, "commit", "-m", "chore: commit while ro handle open")
	roSvc.RefreshGit(ctx)
	if roSvc.Repo().RepoID != origRepoID {
		t.Fatalf("RefreshGit mutated RepoID despite failed read-only migration: %q -> %q", origRepoID, roSvc.Repo().RepoID)
	}
	if _, err := roSvc.Get(ctx, rUnborn.Record.ID); err != nil {
		t.Fatalf("record became invisible after failed RefreshGit migration: %v", err)
	}
}

// 9. [P1 #7-12] Verify rejects non-active records and missing anchored symbols on disk.
func TestHardeningVerifySafety(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	authFile := filepath.Join(repoDir, "pkg", "auth", "token.go")
	if err := os.WriteFile(authFile, []byte("package auth\n\nfunc VerifyToken(s string) error { return nil }\nfunc ParseHeader(s string) string { return s }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "feat: add auth funcs")

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	rec, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Verify both symbols exist",
		PathGlobs: []string{"pkg/auth/token.go"},
		Symbols:   []string{"VerifyToken", "ParseHeader"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Delete ParseHeader (partial missing) -> Verify MUST fail listing ParseHeader (not silently drop it!).
	if err := os.WriteFile(authFile, []byte("package auth\n\nfunc VerifyToken(s string) error { return nil }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(ctx, rec.Record.ID); err == nil || !strings.Contains(err.Error(), "ParseHeader") {
		t.Fatalf("expected Verify to reject missing ParseHeader, got err=%v", err)
	}

	// Delete VerifyToken too (all missing) -> Verify MUST fail listing both symbols!
	if err := os.WriteFile(authFile, []byte("package auth\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(ctx, rec.Record.ID); err == nil || !strings.Contains(err.Error(), "VerifyToken") {
		t.Fatalf("expected Verify to reject all-missing symbols, got err=%v", err)
	}

	// Restore symbols, archive record -> Verify MUST reject non-active record!
	if err := os.WriteFile(authFile, []byte("package auth\n\nfunc VerifyToken(s string) error { return nil }\nfunc ParseHeader(s string) string { return s }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := svc.Archive(ctx, rec.Record.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(ctx, rec.Record.ID); err == nil || !strings.Contains(err.Error(), "archived") {
		t.Fatalf("expected Verify to reject archived record, got err=%v", err)
	}
}

// 10. [P1 #7-13] CheckDiff preserves governing Invariants & Pitfalls under tight budgets, reports OmittedCount, rejects Staged && BaseRef.
func TestHardeningCheckDiffPriorityAndMutualExclusivity(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Reject mutually exclusive Staged && BaseRef.
	if _, err := svc.CheckDiff(ctx, CheckDiffInput{Staged: true, BaseRef: "HEAD"}); err == nil {
		t.Fatal("expected CheckDiff to reject Staged && BaseRef")
	}

	// Add 1 repo-wide Invariant, 1 Pitfall, and 8 verbose Decisions with exact file path (higher specificity!).
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Global invariant that must never be crowded out",
		PathGlobs: []string{"**"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindPitfall,
		Summary:   "Critical pitfall on token validation",
		PathGlobs: []string{"pkg/auth/**"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := svc.Record(ctx, RecordInput{
			Kind:      memory.KindDecision,
			Summary:   fmt.Sprintf("Exact-path verbose decision #%d on token.go", i),
			Detail:    strings.Repeat("Detailed architectural tradeoff context for decision record. ", 3),
			PathGlobs: []string{"pkg/auth/token.go"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Modify pkg/auth/token.go and run CheckDiff with a tight 200-token budget.
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "auth", "token.go"), []byte("package auth\n// modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.CheckDiff(ctx, CheckDiffInput{MaxTokens: 200})
	if err != nil {
		t.Fatalf("CheckDiff failed: %v", err)
	}
	if len(rep.Invariants) != 1 || len(rep.Pitfalls) != 1 {
		t.Fatalf("expected Invariants=1 and Pitfalls=1 preserved despite tight budget, got inv=%d pit=%d", len(rep.Invariants), len(rep.Pitfalls))
	}
	if rep.TotalMatched != 10 {
		t.Fatalf("expected true TotalMatched=10, got %d", rep.TotalMatched)
	}
	if rep.OmittedCount == 0 {
		t.Fatalf("expected OmittedCount > 0 for crowded-out decisions, got %+v", rep)
	}
	md := FormatCheckDiffMarkdown(rep)
	if !strings.Contains(md, "omitted due to token budget") {
		t.Fatalf("expected omission notice in CheckDiff markdown:\n%s", md)
	}
}

// 11. [P2 #7-19 & #6-12] computeFullDrift cache-key collision + non-nil empty slices in List, ExtractCommit, Graph.
func TestHardeningDriftCacheKeyAndNonNilSlices(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repoDir, "a,b.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(t, repoDir, "add", "-A")
	gitExec(t, repoDir, "commit", "-m", "chore: add comma filename")
	headSHA := gitExec(t, repoDir, "rev-parse", "HEAD")

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Empty List and ExtractCommit must return non-nil empty slices (JSON `[]`, not `null`).
	recs, err := svc.List(ctx, store.ListFilter{})
	if err != nil || recs == nil {
		t.Fatalf("expected non-nil empty slice from List, got %#v err=%v", recs, err)
	}
	extracted, err := svc.ExtractCommit(ctx, "HEAD", false)
	if err != nil || extracted == nil {
		t.Fatalf("expected non-nil empty slice from ExtractCommit, got %#v err=%v", extracted, err)
	}

	// Graph depth > 3 must error, and isolated node must return non-nil empty Edges.
	r1, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindDecision,
		Summary:   "Isolated node",
		PathGlobs: []string{"a,b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Graph(ctx, r1.Record.ID, 100); err == nil {
		t.Fatal("expected Graph(depth=100) to fail")
	}
	g, err := svc.Graph(ctx, r1.Record.ID, 1)
	if err != nil || g.Edges == nil {
		t.Fatalf("expected non-nil empty Edges from Graph, got %#v err=%v", g.Edges, err)
	}

	// computeFullDrift cache must NOT collide between ["a,b.go"] (exists) and ["a", "b.go"] (deleted/missing)!
	cache := make(map[string]memory.DriftInfo)
	dExisting := svc.computeFullDrift(ctx, memory.Record{
		CommitSHA: headSHA,
		PathGlobs: []string{"a,b.go"},
	}, cache)
	dMissing := svc.computeFullDrift(ctx, memory.Record{
		CommitSHA: headSHA,
		PathGlobs: []string{"a", "b.go"},
	}, cache)
	if dExisting.Level != memory.FreshnessFresh {
		t.Fatalf("expected existing a,b.go to be fresh, got %+v", dExisting)
	}
	if dMissing.Level != memory.FreshnessStale || len(dMissing.DeletedPaths) == 0 {
		t.Fatalf("cache collision! expected missing [a, b.go] to be stale with DeletedPaths, got %+v", dMissing)
	}
}

// 10. [read-only] A read-only Service must never backfill missing vectors: the write path
// (Record/Init) still embeds-and-stores, while OpenReadOnly handles skip PutVector entirely.
func TestReadOnlyServiceSkipsVectorBackfill(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	svc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "Vector backfill probe record",
		PathGlobs: []string{"pkg/**"},
	}); err != nil {
		t.Fatal(err)
	}
	dbPath := svc.DBPath()
	_ = svc.Close()

	// Drop every stored vector so the record is missing one.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM record_vectors`); err != nil {
		t.Fatalf("delete vector rows: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	roSvc, err := OpenReadOnly(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer roSvc.Close()
	n, model, err := roSvc.backfillMissingVectors(ctx)
	if err != nil {
		t.Fatalf("read-only backfill must not fail: %v", err)
	}
	if n != 0 || model != roSvc.EmbedderName() {
		t.Fatalf("read-only backfill must be a no-op returning (0, embedder=%q), got n=%d model=%q",
			roSvc.EmbedderName(), n, model)
	}

	// The writable path still backfills the same missing vector.
	rwSvc, err := Open(ctx, repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rwSvc.Close()
	nRW, _, err := rwSvc.backfillMissingVectors(ctx)
	if err != nil || nRW != 1 {
		t.Fatalf("writable backfill must still store the missing vector, got n=%d err=%v", nRW, err)
	}
}

// 11. [read-only] Records written while the repository was unborn live under FallbackRepoID;
// after the first commit a read-only handle must still see them, without migrating rows or
// writing repo_id (zero DB bytes, directory entries, and repo_id change).
func TestReadOnlyUnbornFirstCommitVisibility(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "unborn-ro")
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "pkg", "main.go"), []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Unborn repository: no repo_id is persisted and the record lands under FallbackRepoID.
	rwSvc, err := Open(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	dbPath := rwSvc.DBPath()
	engramDir := filepath.Dir(dbPath)
	unbornRepoID := rwSvc.Repo().RepoID
	rec, err := rwSvc.Record(ctx, RecordInput{
		Kind:      memory.KindInvariant,
		Summary:   "UNBORN_FIRST_COMMIT_INVARIANT",
		PathGlobs: []string{"pkg/main.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rwSvc.Close(); err != nil {
		t.Fatal(err)
	}

	// The first commit switches RepoID from FallbackRepoID to the root-commit seed.
	gitExec(t, dir, "add", "-A")
	gitExec(t, dir, "commit", "-m", "chore: first commit")
	discovered, err := gitctx.DiscoverReadOnly(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if discovered.HeadSHA == "" || discovered.RepoID == discovered.FallbackRepoID {
		t.Fatalf("fixture precondition: post-commit RepoID must differ from the unborn fallback, got %+v", discovered)
	}

	repoIDPath := filepath.Join(engramDir, "repo_id")
	if _, err := os.Stat(repoIDPath); !os.IsNotExist(err) {
		t.Fatalf("fixture precondition: repo_id must not exist yet (err=%v)", err)
	}
	beforeDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries, err := os.ReadDir(engramDir)
	if err != nil {
		t.Fatal(err)
	}

	roSvc, err := OpenReadOnly(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer roSvc.Close()

	if got := roSvc.Repo().RepoID; got != unbornRepoID {
		t.Fatalf("read-only handle must bind the unborn FallbackRepoID %q in memory, got %q", unbornRepoID, got)
	}
	got, err := roSvc.Get(ctx, rec.Record.ID)
	if err != nil || got.Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only Get must return the pre-commit record, got %+v err=%v", got, err)
	}
	listed, err := roSvc.List(ctx, store.ListFilter{})
	if err != nil || len(listed) != 1 || listed[0].Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only List must return the pre-commit record, got %+v err=%v", listed, err)
	}
	recalled, err := roSvc.Recall(ctx, RecallInput{Paths: []string{"pkg/main.go"}})
	if err != nil || len(recalled.Records) != 1 || recalled.Records[0].Record.Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only Recall must return the pre-commit record, got %+v err=%v", recalled, err)
	}
	primed, err := roSvc.Prime(ctx, DefaultPrimeMaxTokens)
	if err != nil || primed.ActiveCount != 1 {
		t.Fatalf("read-only Prime must count the pre-commit record, got %+v err=%v", primed, err)
	}
	batch, err := roSvc.BatchGet(ctx, []string{rec.Record.ID})
	if err != nil || len(batch) != 1 || batch[0].Record.Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only BatchGet must return the pre-commit record, got %+v err=%v", batch, err)
	}
	timeline, err := roSvc.Timeline(ctx, TimelineInput{AnchorID: rec.Record.ID})
	if err != nil || len(timeline) != 1 || timeline[0].Record.Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only Timeline must return the pre-commit record, got %+v err=%v", timeline, err)
	}
	graph, err := roSvc.Graph(ctx, rec.Record.ID, 1)
	if err != nil || len(graph.Nodes) != 1 || graph.Nodes[0].Summary != "UNBORN_FIRST_COMMIT_INVARIANT" {
		t.Fatalf("read-only Graph must return the pre-commit record, got %+v err=%v", graph, err)
	}
	audit, err := roSvc.Audit(ctx, false)
	if err != nil || audit.TotalActive != 1 {
		t.Fatalf("read-only Audit must count the pre-commit record, got %+v err=%v", audit, err)
	}
	// Dirty the anchored file so check_diff has a real diff channel to match against.
	if err := os.WriteFile(filepath.Join(dir, "pkg", "main.go"), []byte("package pkg\n\nfunc edited() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diff, err := roSvc.CheckDiff(ctx, CheckDiffInput{})
	if err != nil || diff.TotalMatched != 1 || len(diff.Invariants) != 1 {
		t.Fatalf("read-only CheckDiff must match the pre-commit record, got %+v err=%v", diff, err)
	}

	// Not a single byte, entry, or repo_id file may have been written by the read-only path.
	afterDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDB) != string(beforeDB) {
		t.Fatalf("read-only open/reads mutated the database: %d -> %d bytes", len(beforeDB), len(afterDB))
	}
	afterEntries, err := os.ReadDir(engramDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("read-only open/reads changed store entries: %d -> %d", len(beforeEntries), len(afterEntries))
	}
	for i := range beforeEntries {
		if beforeEntries[i].Name() != afterEntries[i].Name() {
			t.Fatalf("read-only open/reads changed store entry %d: %q -> %q", i, beforeEntries[i].Name(), afterEntries[i].Name())
		}
	}
	if _, err := os.Stat(repoIDPath); !os.IsNotExist(err) {
		t.Fatalf("read-only open created %s (stat err=%v)", repoIDPath, err)
	}
	if got := roSvc.Repo().RepoID; got != unbornRepoID {
		t.Fatalf("read-only reads rebased RepoID from %q to %q", unbornRepoID, got)
	}
}

func TestENGRAM04ReadJSONLLinesLimit(t *testing.T) {
	// Oversized single line exceeding gitctx.MaxLedgerBytes must be rejected without invoking callback.
	oversized := bytes.Repeat([]byte("a"), gitctx.MaxLedgerBytes+1)
	called := false
	err := readJSONLLines(bytes.NewReader(oversized), func(string) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized JSONL line error, got err=%v called=%v", err, called)
	}
	if called {
		t.Fatal("callback must not be invoked for oversized JSONL line")
	}

	// Multi-chunk line (> 64 KiB bufio buffer) within injectable limit must succeed intact.
	multiChunk := strings.Repeat("b", 70*1024)
	var lines []string
	if err := readJSONLLinesWithLimit(strings.NewReader(multiChunk+"\n"), 128*1024, func(line string) error {
		lines = append(lines, line)
		return nil
	}); err != nil {
		t.Fatalf("expected multi-chunk line within limit to succeed, got %v", err)
	}
	if len(lines) != 1 || len(lines[0]) != len(multiChunk) {
		t.Fatalf("unexpected multi-chunk result: count=%d", len(lines))
	}

	// Multi-chunk line exceeding injectable limit must error before invoking callback.
	if err := readJSONLLinesWithLimit(strings.NewReader(strings.Repeat("c", 129*1024)), 128*1024, func(string) error {
		t.Fatal("callback must not be invoked when multi-chunk line exceeds limit")
		return nil
	}); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected multi-chunk limit error, got %v", err)
	}
}
