package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/memory"
)

func TestOpenEscapedURIPaths(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()

	// Path containing '#', '?', '%', and spaces must never truncate or drop PRAGMAs.
	specialDir := filepath.Join(base, "proj#1", "q?a", "100%25 space")
	dbPath := filepath.Join(specialDir, "engram.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open special path failed: %v", err)
	}
	defer st.Close()

	// Must NOT have created truncated file at base/proj.
	if _, err := os.Stat(filepath.Join(base, "proj")); !os.IsNotExist(err) {
		t.Fatalf("SQLite truncated URI at '#' and wrote outside target dir! stat err=%v", err)
	}
	// Exact dbPath must exist with 0600 permissions.
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("expected DB at exact path %q: %v", dbPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on %q, got %o", dbPath, info.Mode().Perm())
	}

	// Verify PRAGMAs survived URI encoding.
	var jm string
	if err := st.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&jm); err != nil || jm != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q (err=%v)", jm, err)
	}
	var bt int
	if err := st.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&bt); err != nil || bt != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d (err=%v)", bt, err)
	}

	rec, err := st.Insert(ctx, memory.Record{
		RepoID:    "repo_uri",
		Kind:      memory.KindInvariant,
		Summary:   "URI escaping preserves special characters",
		PathGlobs: []string{"internal/store/sqlite.go"},
	})
	if err != nil {
		t.Fatalf("Insert on escaped path failed: %v", err)
	}
	got, err := st.Get(ctx, "repo_uri", rec.ID)
	if err != nil || got.Summary != rec.Summary {
		t.Fatalf("Get failed: got=%+v err=%v", got, err)
	}

	// Also verify relative DB paths containing # escape properly.
	t.Chdir(base)
	relDB := filepath.Join("rel#dir", "engram.db")
	stRel, err := Open(relDB)
	if err != nil {
		t.Fatalf("Open relative path with # failed: %v", err)
	}
	defer stRel.Close()
	if _, err := os.Stat(filepath.Join(base, "rel")); !os.IsNotExist(err) {
		t.Fatalf("relative URI truncated at #: stat err=%v", err)
	}
	if info, err := os.Stat(filepath.Join(base, relDB)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on relative db %q, err=%v", relDB, err)
	}
}

func TestFallbackVectorCoexistenceAndRepoIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "vecs", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Same ID in two different repos sharing one DB must succeed cleanly under schema v3 composite PKs.
	rA, err := st.Insert(ctx, memory.Record{
		ID:        "mem_shared",
		RepoID:    "repoA",
		Kind:      memory.KindDecision,
		Summary:   "Repo A shared template",
		PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatalf("insert repoA: %v", err)
	}
	rB, err := st.Insert(ctx, memory.Record{
		ID:        "mem_shared",
		RepoID:    "repoB",
		Kind:      memory.KindDecision,
		Summary:   "Repo B shared template",
		PathGlobs: []string{"b.go"},
	})
	if err != nil {
		t.Fatalf("insert repoB with identical ID failed: %v", err)
	}

	// Local and remote vectors for the SAME (repo, record) must coexist without clobbering.
	localVec := []float32{1, 0, 0, 0}
	remoteVec := []float32{0, 1, 0, 0, 0, 0, 0, 0}
	if err := st.PutVector(ctx, "repoA", rA.ID, "local-hash-4", localVec); err != nil {
		t.Fatalf("PutVector local: %v", err)
	}
	if err := st.PutVector(ctx, "repoA", rA.ID, "http:text-embedding-3-small", remoteVec); err != nil {
		t.Fatalf("PutVector remote: %v", err)
	}
	localMap, err := st.ListVectors(ctx, "repoA", "local-hash-4")
	if err != nil || len(localMap[rA.ID]) != 4 {
		t.Fatalf("expected 4d local vector preserved, got %+v err=%v", localMap, err)
	}
	remoteMap, err := st.ListVectors(ctx, "repoA", "http:text-embedding-3-small")
	if err != nil || len(remoteMap[rA.ID]) != 8 {
		t.Fatalf("expected 8d remote vector preserved, got %+v err=%v", remoteMap, err)
	}

	// PutVector for a record belonging only to repoA under repoB must return ErrNotFound (no hijack).
	rOnlyA, err := st.Insert(ctx, memory.Record{
		ID:        "mem_only_a",
		RepoID:    "repoA",
		Kind:      memory.KindInvariant,
		Summary:   "Only in repoA",
		PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutVector(ctx, "repoA", rOnlyA.ID, "local-hash-4", localVec); err != nil {
		t.Fatal(err)
	}
	if err := st.PutVector(ctx, "repoB", rOnlyA.ID, "local-hash-4", []float32{0, 0, 1, 0}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-repo PutVector hijack attempt, got %v", err)
	}
	// PutVector rejects non-finite vectors.
	if err := st.PutVector(ctx, "repoA", rA.ID, "local-hash-4", []float32{float32(math.NaN()), 1}); err == nil {
		t.Fatal("expected error for NaN vector in PutVector")
	}

	// ListMissingVectorRecords must scope by v.repo_id = r.repo_id!
	// rB has ID "mem_shared" (same as rA), has NO vector in repoB, while repoA HAS "local-hash-4".
	missingB, err := st.ListMissingVectorRecords(ctx, "repoB", "local-hash-4")
	if err != nil || len(missingB) != 1 || missingB[0].ID != rB.ID {
		t.Fatalf("expected repoB missing vector for %s, got %+v err=%v", rB.ID, missingB, err)
	}
}

func TestFTS5BM25WeightAlignmentAndMonotonicRanking(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "bm25", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Insert background corpus so IDF statistics are realistic.
	for i := 0; i < 12; i++ {
		if _, err := st.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   fmt.Sprintf("Unrelated subsystem configuration note number %d", i),
			Detail:    "Covers metrics collection, HTTP routing, graceful shutdown, and logging conventions.",
			PathGlobs: []string{fmt.Sprintf("pkg/mod%d/file.go", i)},
		}); err != nil {
			t.Fatal(err)
		}
	}

	summaryHit, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Enable WAL and busy_timeout for SQLite",
		Detail:    "Standard concurrency note.",
		PathGlobs: []string{"internal/db/a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	detailHit, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Database configuration guideline",
		Detail:    "Enable WAL and busy_timeout for SQLite connections.",
		PathGlobs: []string{"internal/db/b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	weakHit, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "General engineering handbook overview",
		Detail:    "Long narrative discussing release checklists, deployment pipelines, code reviews, monitoring alerts, incident response, and briefly mentioning WAL somewhere near the end.",
		PathGlobs: []string{"internal/db/c.go"},
	})
	if err != nil {
		t.Fatal(err)
	}

	scores, err := st.queryFTS(ctx, "r1", "WAL busy_timeout")
	if err != nil {
		t.Fatalf("queryFTS failed: %v", err)
	}
	if !(scores[summaryHit.ID] > scores[detailHit.ID] && scores[detailHit.ID] > scores[weakHit.ID]) {
		t.Fatalf("expected BM25 order summary (%f) > detail (%f) > weak (%f)",
			scores[summaryHit.ID], scores[detailHit.ID], scores[weakHit.ID])
	}

	// Verify FTS errors propagate instead of being silently swallowed.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.Search(cancelled, "r1", SearchOptions{Query: "WAL"}); err == nil {
		t.Fatal("expected cancelled context error from Search")
	}
}

func TestPermissionsSafetyAndReadOnlyDoctor(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()

	// 1. Existing non-managed parent dir (e.g. --db /shared/custom.db) must NOT be chmodded to 0700!
	sharedDir := filepath.Join(base, "shared")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customDB := filepath.Join(sharedDir, "custom.db")
	stCustom, err := Open(customDB)
	if err != nil {
		t.Fatalf("Open custom DB: %v", err)
	}
	if _, err := stCustom.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Test WAL creation",
		PathGlobs: []string{"a.go"},
	}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(sharedDir); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("Open mutated existing arbitrary parent dir perm: got %o (err=%v), want 0755", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(customDB); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on customDB, got %o (err=%v)", info.Mode().Perm(), err)
	}
	// RepairPermissions on unmanaged dir must still leave sharedDir untouched at 0755!
	if err := stCustom.RepairPermissions(); err != nil {
		t.Fatalf("RepairPermissions custom DB: %v", err)
	}
	if info, err := os.Stat(sharedDir); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("RepairPermissions mutated arbitrary parent dir perm: got %o, want 0755", info.Mode().Perm())
	}
	_ = stCustom.Close()

	// Protected system dir helper check.
	if !isSharedOrSystemDir("/tmp") || !isSharedOrSystemDir(os.TempDir()) {
		t.Fatal("expected /tmp and os.TempDir() to be recognized as protected shared/system dirs")
	}

	// 2. Managed <repo>/.git/engram dir + ReadOnlyPermsCheck / OpenReadOnly + WAL/SHM sidecar checks.
	gitDir := filepath.Join(base, "repo", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(gitDir, "engram")
	managedDB := filepath.Join(managedDir, "engram.db")

	st, err := Open(managedDB)
	if err != nil {
		t.Fatalf("Open managed DB: %v", err)
	}
	if _, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindInvariant,
		Summary:   "Keep WAL active for sidecar perm test",
		PathGlobs: []string{"main.go"},
	}); err != nil {
		t.Fatal(err)
	}
	// Loosen permissions on dir, db, and any active -wal/-shm sidecar while DB is open.
	if err := os.Chmod(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(managedDB, 0o644); err != nil {
		t.Fatal(err)
	}
	walPath := managedDB + "-wal"
	if _, err := os.Stat(walPath); err == nil {
		if err := os.Chmod(walPath, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// OpenWithOptions(ReadOnlyPermsCheck: true) must NOT silently mutate permissions.
	stDiag, err := OpenWithOptions(managedDB, OpenOptions{ReadOnlyPermsCheck: true})
	if err != nil {
		t.Fatalf("OpenWithOptions ReadOnlyPermsCheck failed: %v", err)
	}
	rep, err := stDiag.CheckIntegrity(ctx, "r1", "")
	if err != nil {
		t.Fatalf("CheckIntegrity failed: %v", err)
	}
	if rep.DirModeOK || rep.FileModeOK {
		t.Fatalf("expected CheckIntegrity to observe loose 0755/0644 perms, got %+v", rep)
	}
	if _, err := os.Stat(walPath); err == nil && rep.SidecarModeOK {
		t.Fatalf("expected SidecarModeOK=false when -wal is 0644, got %+v", rep)
	}

	// OpenReadOnly must also inspect cleanly without mutating perms.
	stRO, err := OpenReadOnly(managedDB)
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	repRO, err := stRO.CheckIntegrity(ctx, "r1", "")
	if err != nil {
		t.Fatalf("OpenReadOnly CheckIntegrity failed: %v", err)
	}
	if !repRO.SQLiteIntegrityOK || !repRO.FTSInSync || repRO.DirModeOK || repRO.FileModeOK {
		t.Fatalf("unexpected OpenReadOnly CheckIntegrity report: %+v", repRO)
	}
	_ = stRO.Close()

	// RepairPermissions on managed store fixes dir (0700), db (0600), and sidecars (0600).
	if err := stDiag.RepairPermissions(); err != nil {
		t.Fatalf("RepairPermissions failed: %v", err)
	}
	repFixed, err := stDiag.CheckIntegrity(ctx, "r1", "")
	if err != nil {
		t.Fatalf("CheckIntegrity after repair failed: %v", err)
	}
	if !repFixed.DirModeOK || !repFixed.FileModeOK || !repFixed.SidecarModeOK {
		t.Fatalf("expected all permission checks OK after RepairPermissions, got %+v", repFixed)
	}
	_ = stDiag.Close()
	_ = st.Close()
}

func TestCheckIntegrityFTSParityAndErrors(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "fts", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	r1, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Alpha record", PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Beta record", PathGlobs: []string{"b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt FTS parity while keeping COUNT(*) equal (records={r1,r2}, fts={r1,r1})!
	if _, err := st.db.ExecContext(ctx, `DELETE FROM records_fts WHERE id = ?`, r2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO records_fts (id, repo_id, summary, detail, paths, symbols, tags) VALUES (?, 'r1', 'Alpha record', '', 'a.go', '', '')`, r1.ID); err != nil {
		t.Fatal(err)
	}

	rep, err := st.CheckIntegrity(ctx, "r1", "")
	if err != nil {
		t.Fatalf("CheckIntegrity failed: %v", err)
	}
	if rep.RecordCount != 2 || rep.FTSCount != 2 {
		t.Fatalf("expected equal counts 2==2 for parity test, got %+v", rep)
	}
	if rep.FTSInSync {
		t.Fatalf("expected FTSInSync=false on duplicate/missing FTS IDs even with equal counts, got %+v", rep)
	}

	// RebuildFTS restores parity.
	n, err := st.RebuildFTS(ctx)
	if err != nil || n != 2 {
		t.Fatalf("RebuildFTS failed: n=%d err=%v", n, err)
	}
	rep2, err := st.CheckIntegrity(ctx, "r1", "")
	if err != nil || !rep2.FTSInSync {
		t.Fatalf("expected FTSInSync=true after RebuildFTS, got %+v err=%v", rep2, err)
	}

	// Content drift in records_fts is also caught.
	if _, err := st.db.ExecContext(ctx, `UPDATE records_fts SET summary = 'Drifted' WHERE id = ?`, r1.ID); err != nil {
		t.Fatal(err)
	}
	repDrift, err := st.CheckIntegrity(ctx, "r1", "")
	if err != nil || repDrift.FTSInSync {
		t.Fatalf("expected FTSInSync=false on summary drift, got %+v err=%v", repDrift, err)
	}

	// Cancelled context must return error, never a fake-healthy report.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.CheckIntegrity(cancelled, "r1", ""); err == nil {
		t.Fatal("expected CheckIntegrity to return error on cancelled context")
	}
}

func TestMergeLifecycleFullLWW(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lww", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	t3 := t2.Add(time.Minute)
	t4 := t3.Add(time.Minute)

	r1, err := st.Insert(ctx, memory.Record{
		RepoID:        "r1",
		Kind:          memory.KindInvariant,
		Summary:       "Original summary tokenA",
		Detail:        "Original detail",
		CommitSHA:     "aaa1111",
		BranchHint:    "main",
		PathGlobs:     []string{"pkg/a.go"},
		Symbols:       []string{"OldSym"},
		SymbolAnchors: []memory.SymbolAnchor{{Path: "pkg/a.go", Symbol: "OldSym", SigHash: "oldhash"}},
		Confidence:    0.7,
		CreatedAt:     t1,
		UpdatedAt:     t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindInvariant,
		Summary:   "Replacement invariant",
		PathGlobs: []string{"pkg/a.go"},
		CreatedAt: t1,
		UpdatedAt: t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutVector(ctx, "r1", r1.ID, "local-hash-4", []float32{1, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}

	// 1. Sub-second same-second UpdatedAt must be idempotent (no-op).
	updated, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:        r1.ID,
		Status:    memory.StatusArchived,
		UpdatedAt: t1.Add(500 * time.Millisecond),
	})
	if err != nil || updated {
		t.Fatalf("expected sub-second same-second update to be no-op, got updated=%v err=%v", updated, err)
	}

	// 2. Newer LWW merge updates SymbolAnchors, Confidence, Summary, Detail, FTS5, and invalidates stale vector.
	updated, err = st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:            r1.ID,
		Status:        memory.StatusActive,
		Summary:       "Refreshed summary tokenB",
		Detail:        "Refreshed detail",
		CommitSHA:     "bbb2222",
		PathGlobs:     []string{"pkg/a.go"},
		Symbols:       []string{"NewSym"},
		SymbolAnchors: []memory.SymbolAnchor{{Path: "pkg/a.go", Symbol: "NewSym", SigHash: "newhash"}},
		Confidence:    1.0,
		UpdatedAt:     t2,
	})
	if err != nil || !updated {
		t.Fatalf("MergeLifecycle content/anchor update failed: updated=%v err=%v", updated, err)
	}
	got, err := st.Get(ctx, "r1", r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CommitSHA != "bbb2222" || got.Confidence != 1.0 || len(got.SymbolAnchors) != 1 || got.SymbolAnchors[0].SigHash != "newhash" || got.Summary != "Refreshed summary tokenB" {
		t.Fatalf("MergeLifecycle dropped fields: %+v", got)
	}
	// FTS5 must now match tokenB and NOT tokenA!
	hitsB, err := st.Search(ctx, "r1", SearchOptions{Query: "tokenB"})
	if err != nil || len(hitsB) != 1 || hitsB[0].Record.ID != r1.ID {
		t.Fatalf("expected FTS5 match on updated summary tokenB, got %+v err=%v", hitsB, err)
	}
	hitsA, err := st.Search(ctx, "r1", SearchOptions{Query: "tokenA"})
	if err != nil || len(hitsA) != 0 {
		t.Fatalf("expected old FTS5 tokenA removed, got %+v err=%v", hitsA, err)
	}
	// Stale vector must be invalidated when content changed.
	vecs, err := st.ListVectors(ctx, "r1", "local-hash-4")
	if err != nil || len(vecs) != 0 {
		t.Fatalf("expected stale vector invalidated on content change, got %+v err=%v", vecs, err)
	}

	// 3. Transition to superseded upserts 'supersedes' edge and sets valid_to.
	updated, err = st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           r1.ID,
		Status:       memory.StatusSuperseded,
		SupersededBy: r2.ID,
		UpdatedAt:    t3,
	})
	if err != nil || !updated {
		t.Fatalf("MergeLifecycle supersede failed: updated=%v err=%v", updated, err)
	}
	edges, err := st.EdgesFor(ctx, "r1", r1.ID, false)
	if err != nil || len(edges) != 1 || edges[0].Relation != memory.RelSupersedes || edges[0].FromID != r2.ID {
		t.Fatalf("expected supersedes edge upserted by MergeLifecycle, got %+v err=%v", edges, err)
	}

	// 4. Subsequent newer update omitting SupersededBy and ValidTo MUST preserve both!
	updated, err = st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:        r1.ID,
		Status:    memory.StatusSuperseded,
		UpdatedAt: t4,
	})
	if err != nil || !updated {
		t.Fatalf("MergeLifecycle preserve test failed: updated=%v err=%v", updated, err)
	}
	got4, err := st.Get(ctx, "r1", r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got4.SupersededBy != r2.ID {
		t.Fatalf("MergeLifecycle wiped SupersededBy: got %q, want %q", got4.SupersededBy, r2.ID)
	}
	if !got4.ValidTo.Equal(t3) {
		t.Fatalf("MergeLifecycle overwrote ValidTo: got %v, want %v", got4.ValidTo, t3)
	}

	// 5. Concurrent LWW merges must never regress UpdatedAt.
	var wg sync.WaitGroup
	for i := 1; i <= 6; i++ {
		wg.Add(1)
		go func(sec int) {
			defer wg.Done()
			_, _ = st.MergeLifecycle(ctx, "r1", memory.Record{
				ID:         r1.ID,
				Status:     memory.StatusSuperseded,
				BranchHint: fmt.Sprintf("br-%d", sec),
				UpdatedAt:  t4.Add(time.Duration(sec) * time.Second),
			})
		}(i)
	}
	wg.Wait()
	finalRec, err := st.Get(ctx, "r1", r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !finalRec.UpdatedAt.Equal(t4.Add(6 * time.Second)) {
		t.Fatalf("expected highest concurrent LWW timestamp %v, got %v", t4.Add(6*time.Second), finalRec.UpdatedAt)
	}
}

func TestTimelineHardening(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "tl", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var recs []memory.Record
	for i := 0; i < 5; i++ {
		r, err := st.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   fmt.Sprintf("Timeline item %d", i),
			PathGlobs: []string{"main.go"},
			CreatedAt: base.Add(time.Duration(i) * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}

	// 1. math.MaxInt for Before and After must NOT panic with signed integer overflow!
	all, err := st.Timeline(ctx, "r1", TimelineOptions{
		AnchorID: recs[2].ID,
		Before:   math.MaxInt,
		After:    math.MaxInt,
	})
	if err != nil || len(all) != 5 {
		t.Fatalf("Timeline with math.MaxInt failed: len=%d err=%v", len(all), err)
	}

	// 2. Explicit 0 before/after via BeforeSet/AfterSet returns ONLY the anchor.
	onlyAnchor, err := st.Timeline(ctx, "r1", TimelineOptions{
		AnchorID:  recs[2].ID,
		Before:    0,
		BeforeSet: true,
		After:     0,
		AfterSet:  true,
	})
	if err != nil || len(onlyAnchor) != 1 || onlyAnchor[0].ID != recs[2].ID {
		t.Fatalf("expected only anchor for explicit Before=0, After=0, got %+v err=%v", onlyAnchor, err)
	}

	// 3. Since/Until applied in anchor mode.
	bounded, err := st.Timeline(ctx, "r1", TimelineOptions{
		AnchorID: recs[2].ID,
		Before:   5,
		After:    5,
		Since:    base.Add(1 * time.Hour),
		Until:    base.Add(3 * time.Hour),
	})
	if err != nil || len(bounded) != 3 || bounded[0].ID != recs[1].ID || bounded[2].ID != recs[3].ID {
		t.Fatalf("expected Since/Until to bound anchor timeline to [1..3], got %+v err=%v", bounded, err)
	}
	// Anchor outside Since/Until returns ErrNotFound.
	if _, err := st.Timeline(ctx, "r1", TimelineOptions{
		AnchorID: recs[0].ID,
		Since:    base.Add(2 * time.Hour),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when anchor outside Since window, got %v", err)
	}

	// 4. Limit applied in anchor mode, keeping anchor included.
	limited, err := st.Timeline(ctx, "r1", TimelineOptions{
		AnchorID: recs[2].ID,
		Before:   5,
		After:    5,
		Limit:    3,
	})
	if err != nil || len(limited) != 3 || limited[1].ID != recs[2].ID {
		t.Fatalf("expected Limit=3 centered on anchor, got %+v err=%v", limited, err)
	}
}

func TestInsertValidationOrderAndInactiveValidTo(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "ins", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Negative and NaN confidence must be rejected BEFORE any 0 -> 1.0 defaulting.
	for _, conf := range []float64{-0.5, math.NaN(), math.Inf(1), 1.5} {
		if _, err := st.Insert(ctx, memory.Record{
			RepoID:     "r1",
			Kind:       memory.KindDecision,
			Summary:    "Bad confidence",
			PathGlobs:  []string{"a.go"},
			Confidence: conf,
		}); err == nil {
			t.Errorf("expected Insert to reject confidence %v", conf)
		}
	}

	// Leading slash and traversal in PathGlobs and SymbolAnchors must be rejected.
	if _, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Abs path",
		PathGlobs: []string{"/etc/passwd"},
	}); err == nil {
		t.Fatal("expected Insert to reject leading slash PathGlob")
	}
	if _, err := st.Insert(ctx, memory.Record{
		RepoID:        "r1",
		Kind:          memory.KindDecision,
		Summary:       "Bad anchor",
		PathGlobs:     []string{"a.go"},
		SymbolAnchors: []memory.SymbolAnchor{{Path: "../outside.go", Symbol: "X"}},
	}); err == nil {
		t.Fatal("expected Insert to reject escaping SymbolAnchor")
	}

	// Inserting an archived record without ValidTo must backfill ValidTo = UpdatedAt.
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	arch, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Status:    memory.StatusArchived,
		Summary:   "Imported archived record",
		PathGlobs: []string{"a.go"},
		CreatedAt: t0,
		UpdatedAt: t0.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Insert archived failed: %v", err)
	}
	if !arch.ValidTo.Equal(t0.Add(time.Hour)) {
		t.Fatalf("expected ValidTo backfilled to UpdatedAt %v, got %v", t0.Add(time.Hour), arch.ValidTo)
	}
	if arch.ValidAt(t0.Add(2 * time.Hour)) {
		t.Fatal("expected archived record to NOT be ValidAt after its ValidTo")
	}
}

func TestSchemaMigrationsV1V2ToV3AndFutureRejection(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()

	// 1. v1 DB with valid, self, and orphan superseded_by must migrate cleanly to v3 with 0 orphan edges.
	v1Path := filepath.Join(base, "v1", "engram.db")
	if err := os.MkdirAll(filepath.Dir(v1Path), 0o700); err != nil {
		t.Fatal(err)
	}
	rawV1, err := sql.Open("sqlite", v1Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`CREATE TABLE records (
			id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
			summary TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', commit_sha TEXT NOT NULL DEFAULT '',
			branch_hint TEXT NOT NULL DEFAULT '', path_globs_json TEXT NOT NULL,
			symbols_json TEXT NOT NULL DEFAULT '[]', tags_json TEXT NOT NULL DEFAULT '[]',
			superseded_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);`,
		`CREATE VIRTUAL TABLE records_fts USING fts5(id UNINDEXED, repo_id UNINDEXED, summary, detail, paths, symbols, tags, tokenize='unicode61');`,
		`INSERT INTO schema_meta VALUES ('schema_version', '1');`,
		`INSERT INTO records VALUES ('mem_valid_old', 'r1', 'decision', 'superseded', 'Old', '', 'aaa', 'main', '["a.go"]', '[]', '[]', 'mem_valid_new', '2026-12-01T00:00:00Z', '2026-12-05T00:00:00Z');`,
		`INSERT INTO records VALUES ('mem_valid_new', 'r1', 'decision', 'active', 'New', '', 'bbb', 'main', '["a.go"]', '[]', '[]', '', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z');`,
		`INSERT INTO records VALUES ('mem_orphan_ref', 'r1', 'decision', 'superseded', 'Orphan', '', 'ccc', 'main', '["a.go"]', '[]', '[]', 'mem_missing', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z');`,
		`INSERT INTO records VALUES ('mem_self_ref', 'r1', 'decision', 'superseded', 'Self', '', 'ddd', 'main', '["a.go"]', '[]', '[]', 'mem_self_ref', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z');`,
		`INSERT INTO records_fts VALUES ('mem_valid_old', 'r1', 'Old', '', 'a.go', '', '');`,
		`INSERT INTO records_fts VALUES ('mem_valid_new', 'r1', 'New', '', 'a.go', '', '');`,
		`INSERT INTO records_fts VALUES ('mem_orphan_ref', 'r1', 'Orphan', '', 'a.go', '', '');`,
		`INSERT INTO records_fts VALUES ('mem_self_ref', 'r1', 'Self', '', 'a.go', '', '');`,
	} {
		if _, err := rawV1.Exec(stmt); err != nil {
			t.Fatalf("v1 stmt: %v", err)
		}
	}
	_ = rawV1.Close()

	stV1, err := Open(v1Path)
	if err != nil {
		t.Fatalf("Open v1 db failed: %v", err)
	}
	repV1, err := stV1.CheckIntegrity(ctx, "r1", "")
	if err != nil || !repV1.SQLiteIntegrityOK || repV1.SchemaVersion != "3" || repV1.OrphanEdgeCount != 0 || repV1.EdgeCount != 1 {
		t.Fatalf("expected clean v1->v3 migration with 1 valid edge and 0 orphans, got %+v err=%v", repV1, err)
	}
	_ = stV1.Close()

	// 2. v2 DB with legacy single-column PKs migrates cleanly to v3 composite PKs.
	v2Path := filepath.Join(base, "v2", "engram.db")
	if err := os.MkdirAll(filepath.Dir(v2Path), 0o700); err != nil {
		t.Fatal(err)
	}
	rawV2, err := sql.Open("sqlite", v2Path)
	if err != nil {
		t.Fatal(err)
	}
	vecBlob := embed.PackFloat32([]float32{1, 0, 0, 0})
	for _, stmt := range []string{
		`CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`CREATE TABLE records (
			id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
			summary TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', commit_sha TEXT NOT NULL DEFAULT '',
			branch_hint TEXT NOT NULL DEFAULT '', path_globs_json TEXT NOT NULL,
			symbols_json TEXT NOT NULL DEFAULT '[]', symbol_anchors_json TEXT NOT NULL DEFAULT '[]',
			tags_json TEXT NOT NULL DEFAULT '[]', superseded_by TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 1.0, access_count INTEGER NOT NULL DEFAULT 0,
			last_recalled_at TEXT NOT NULL DEFAULT '', valid_from TEXT NOT NULL DEFAULT '',
			valid_to TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);`,
		`CREATE VIRTUAL TABLE records_fts USING fts5(id UNINDEXED, repo_id UNINDEXED, summary, detail, paths, symbols, tags, tokenize='unicode61');`,
		`CREATE TABLE record_edges (
			id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, from_id TEXT NOT NULL, to_id TEXT NOT NULL,
			relation TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', valid_from TEXT NOT NULL,
			valid_to TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(repo_id, from_id, to_id, relation)
		);`,
		`CREATE TABLE record_vectors (
			record_id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, model TEXT NOT NULL,
			dims INTEGER NOT NULL, vector BLOB NOT NULL, updated_at TEXT NOT NULL
		);`,
		`INSERT INTO schema_meta VALUES ('schema_version', '2');`,
		`INSERT INTO records VALUES ('mem_1', 'repoA', 'decision', 'active', 'V2 record', '', 'aaa', 'main', '["a.go"]', '[]', '[]', '[]', '', 1.0, 0, '', '2026-12-01T00:00:00Z', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');`,
		`INSERT INTO records_fts VALUES ('mem_1', 'repoA', 'V2 record', '', 'a.go', '', '');`,
	} {
		if _, err := rawV2.Exec(stmt); err != nil {
			t.Fatalf("v2 stmt: %v", err)
		}
	}
	if _, err := rawV2.Exec(`INSERT INTO record_vectors VALUES ('mem_1', 'repoA', 'local-hash-4', 4, ?, '2026-12-01T00:00:00Z')`, vecBlob); err != nil {
		t.Fatal(err)
	}
	// Also insert an orphan vector for a nonexistent record -> should be dropped cleanly during v3 migration.
	if _, err := rawV2.Exec(`INSERT INTO record_vectors VALUES ('mem_ghost', 'repoA', 'local-hash-4', 4, ?, '2026-12-01T00:00:00Z')`, vecBlob); err != nil {
		t.Fatal(err)
	}
	_ = rawV2.Close()

	stV2, err := Open(v2Path)
	if err != nil {
		t.Fatalf("Open v2 db failed: %v", err)
	}
	repV2, err := stV2.CheckIntegrity(ctx, "repoA", "local-hash-4")
	if err != nil || repV2.SchemaVersion != "3" || repV2.VectorCount != 1 {
		t.Fatalf("unexpected v2->v3 report: %+v err=%v", repV2, err)
	}
	// Verify v3 composite PK allows multi-model coexistence AND cross-repo identical record ID!
	if err := stV2.PutVector(ctx, "repoA", "mem_1", "http:remote-8", []float32{1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("multi-model PutVector after v2->v3 failed: %v", err)
	}
	if _, err := stV2.Insert(ctx, memory.Record{
		ID: "mem_1", RepoID: "repoB", Kind: memory.KindDecision, Summary: "Same ID in repoB", PathGlobs: []string{"b.go"},
	}); err != nil {
		t.Fatalf("cross-repo same ID after v2->v3 failed: %v", err)
	}
	_ = stV2.Close()

	// 3. Future schema version (e.g. v99) must be rejected without downgrading schema_meta!
	futurePath := filepath.Join(base, "future", "engram.db")
	stFut, err := Open(futurePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stFut.db.ExecContext(ctx, `UPDATE schema_meta SET value = '99' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	_ = stFut.Close()

	if _, err := Open(futurePath); err == nil {
		t.Fatal("expected Open to reject future schema version 99")
	}
	if _, err := OpenReadOnly(futurePath); err == nil {
		t.Fatal("expected OpenReadOnly to reject future schema version 99")
	}
	// Verify schema_version was NOT downgraded!
	rawCheck, err := sql.Open("sqlite", futurePath)
	if err != nil {
		t.Fatal(err)
	}
	var stillVer string
	if err := rawCheck.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&stillVer); err != nil || stillVer != "99" {
		t.Fatalf("future schema version was mutated: got %q err=%v", stillVer, err)
	}
	_ = rawCheck.Close()
}

func TestMigrateRepoIDConflictsAndSatelliteTables(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "mig", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create overlapping records, edges, and vectors in oldRepo and newRepo.
	for _, repo := range []string{"oldRepo", "newRepo"} {
		for _, id := range []string{"mem_a", "mem_b"} {
			if _, err := st.Insert(ctx, memory.Record{
				ID: id, RepoID: repo, Kind: memory.KindDecision, Summary: repo + " " + id, PathGlobs: []string{"a.go"},
			}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.AddEdge(ctx, memory.Edge{
			RepoID: repo, FromID: "mem_a", ToID: "mem_b", Relation: memory.RelRelatesTo, Note: repo,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.PutVector(ctx, repo, "mem_a", "local-hash-4", []float32{1, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
	}
	// Plus a unique record only in oldRepo.
	if _, err := st.Insert(ctx, memory.Record{
		ID: "mem_only_old", RepoID: "oldRepo", Kind: memory.KindPitfall, Summary: "Only old", PathGlobs: []string{"old.go"},
	}); err != nil {
		t.Fatal(err)
	}

	moved, err := st.MigrateRepoID(ctx, "oldRepo", "newRepo")
	if err != nil {
		t.Fatalf("MigrateRepoID failed on colliding edges/records: %v", err)
	}
	if moved != 1 {
		t.Fatalf("expected 1 non-colliding record moved, got %d", moved)
	}
	if _, err := st.Get(ctx, "newRepo", "mem_only_old"); err != nil {
		t.Fatalf("expected mem_only_old under newRepo: %v", err)
	}

	// Now test satellite migration when oldRepo has 0 rows in records (moved == 0)!
	if _, err := st.db.ExecContext(ctx, `INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at) VALUES ('edg_sat', 'satOld', 'mem_only_old', 'mem_b', 'depends_on', 'sat', '2026-12-01T00:00:00Z', '', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	moved2, err := st.MigrateRepoID(ctx, "satOld", "newRepo")
	if err != nil || moved2 != 0 {
		t.Fatalf("MigrateRepoID satellite-only failed: moved=%d err=%v", moved2, err)
	}
	edges, err := st.ListEdges(ctx, "newRepo")
	if err != nil {
		t.Fatal(err)
	}
	foundSat := false
	for _, e := range edges {
		if e.ID == "edg_sat" {
			foundSat = true
		}
	}
	if !foundSat {
		t.Fatalf("expected satellite edge migrated even when records moved==0, got %+v", edges)
	}
}

func TestBiTemporalSearchGraphSupersedeAndGlobs(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "bitemp", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	past := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mid := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	later := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)

	// 1. Default Search must exclude active records whose ValidTo expired or ValidFrom is in the future.
	expiredRec, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Status: memory.StatusActive,
		Summary: "Expired active record", PathGlobs: []string{"pkg/a.go"},
		CreatedAt: past, ValidFrom: past, ValidTo: mid,
	})
	if err != nil {
		t.Fatal(err)
	}
	futureRec, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Status: memory.StatusActive,
		Summary: "Future active record", PathGlobs: []string{"pkg/a.go"},
		CreatedAt: past, ValidFrom: future,
	})
	if err != nil {
		t.Fatal(err)
	}
	liveRec, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Status: memory.StatusActive,
		Summary: "Live active record", PathGlobs: []string{"pkg/a.go"},
		CreatedAt: past, ValidFrom: past,
	})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := st.Search(ctx, "r1", SearchOptions{Paths: []string{"pkg/a.go"}})
	if err != nil || len(hits) != 1 || hits[0].Record.ID != liveRec.ID {
		t.Fatalf("expected only liveRec in default Search (excluding %s and %s), got %+v err=%v", expiredRec.ID, futureRec.ID, hits, err)
	}

	// 2. AsOf graph edge filtering: future edge excluded, historical invalidated edge included!
	neighborPast, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindPitfall,
		Summary: "Historical neighbor", PathGlobs: []string{"other/past.go"},
		CreatedAt: past, ValidFrom: past,
	})
	if err != nil {
		t.Fatal(err)
	}
	neighborFutureEdge, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindPitfall,
		Summary: "Future edge neighbor", PathGlobs: []string{"other/future.go"},
		CreatedAt: past, ValidFrom: past,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Edge valid [past, later) -> valid at mid even though later invalidated!
	if _, err := st.AddEdge(ctx, memory.Edge{
		RepoID: "r1", FromID: liveRec.ID, ToID: neighborPast.ID, Relation: memory.RelDependsOn,
		ValidFrom: past, ValidTo: later, CreatedAt: past,
	}); err != nil {
		t.Fatal(err)
	}
	// Edge created at later -> NOT valid at mid!
	if _, err := st.AddEdge(ctx, memory.Edge{
		RepoID: "r1", FromID: liveRec.ID, ToID: neighborFutureEdge.ID, Relation: memory.RelDependsOn,
		ValidFrom: later, CreatedAt: later,
	}); err != nil {
		t.Fatal(err)
	}
	asOfHits, err := st.Search(ctx, "r1", SearchOptions{
		Paths:        []string{"pkg/a.go"},
		AsOf:         mid,
		IncludeGraph: true,
	})
	if err != nil {
		t.Fatalf("AsOf graph search failed: %v", err)
	}
	gotIDs := make(map[string]bool)
	for _, h := range asOfHits {
		gotIDs[h.Record.ID] = true
	}
	if !gotIDs[neighborPast.ID] {
		t.Fatalf("expected historical invalidated edge valid at AsOf to surface %s, got %+v", neighborPast.ID, asOfHits)
	}
	if gotIDs[neighborFutureEdge.ID] {
		t.Fatalf("expected edge created after AsOf NOT to leak %s, got %+v", neighborFutureEdge.ID, asOfHits)
	}

	// 3. Vector-only Search must filter out unmatched records!
	if err := st.PutVector(ctx, "r1", liveRec.ID, "test-vec", []float32{1, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutVector(ctx, "r1", neighborPast.ID, "test-vec", []float32{0, 1, 0, 0}); err != nil {
		t.Fatal(err)
	}
	vecHits, err := st.Search(ctx, "r1", SearchOptions{
		QueryVector: []float32{1, 0, 0, 0},
		VectorModel: "test-vec",
	})
	if err != nil || len(vecHits) != 1 || vecHits[0].Record.ID != liveRec.ID {
		t.Fatalf("expected vector-only search to return only matching liveRec, got %+v err=%v", vecHits, err)
	}

	// 4. InsertAndSupersede atomicity: rolls back insert when oldID is missing!
	beforeList, _ := st.List(ctx, "r1", ListFilter{})
	if _, err := st.InsertAndSupersede(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Should roll back", PathGlobs: []string{"x.go"},
	}, "mem_nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from InsertAndSupersede, got %v", err)
	}
	afterList, _ := st.List(ctx, "r1", ListFilter{})
	if len(afterList) != len(beforeList) {
		t.Fatalf("InsertAndSupersede left orphaned record on failure: before=%d after=%d", len(beforeList), len(afterList))
	}
	// Succeeds atomically when oldID exists.
	repNew, err := st.InsertAndSupersede(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Atomic replacement", PathGlobs: []string{"pkg/a.go"},
	}, liveRec.ID)
	if err != nil {
		t.Fatalf("InsertAndSupersede valid failed: %v", err)
	}
	oldAfter, err := st.Get(ctx, "r1", liveRec.ID)
	if err != nil || oldAfter.Status != memory.StatusSuperseded || oldAfter.SupersededBy != repNew.ID {
		t.Fatalf("expected old record superseded atomically, got %+v err=%v", oldAfter, err)
	}

	// 5. Supersede hardening: rejects inactive replacement, preserves existing valid_to, invalidates prior supersedes edge.
	if err := st.Supersede(ctx, "r1", repNew.ID, liveRec.ID); err == nil {
		t.Fatal("expected Supersede to reject inactive/cyclic replacement")
	}
	// Even if an active record already has a supersedes edge A -> B, Supersede(A, B) must reject the cycle!
	cycA, err := st.Insert(ctx, memory.Record{RepoID: "r1", Kind: memory.KindDecision, Summary: "Cycle A", PathGlobs: []string{"c.go"}})
	if err != nil {
		t.Fatal(err)
	}
	cycB, err := st.Insert(ctx, memory.Record{RepoID: "r1", Kind: memory.KindDecision, Summary: "Cycle B", PathGlobs: []string{"c.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddEdge(ctx, memory.Edge{RepoID: "r1", FromID: cycA.ID, ToID: cycB.ID, Relation: memory.RelSupersedes}); err != nil {
		t.Fatal(err)
	}
	if err := st.Supersede(ctx, "r1", cycA.ID, cycB.ID); err == nil {
		t.Fatal("expected Supersede to reject transitive cycle even when replacement is active")
	}
	// Manually record original valid_to on liveRec and re-supersede with another active record.
	origValidTo := oldAfter.ValidTo
	repNew2, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Second replacement", PathGlobs: []string{"pkg/a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Supersede(ctx, "r1", liveRec.ID, repNew2.ID); err != nil {
		t.Fatalf("re-supersede failed: %v", err)
	}
	oldReSup, _ := st.Get(ctx, "r1", liveRec.ID)
	if !oldReSup.ValidTo.Equal(origValidTo) {
		t.Fatalf("expected re-supersede to preserve original valid_to %v, got %v", origValidTo, oldReSup.ValidTo)
	}
	activeEdges, _ := st.EdgesFor(ctx, "r1", liveRec.ID, false)
	activeSupFromFirst := false
	activeSupFromSecond := false
	for _, e := range activeEdges {
		if e.Relation == memory.RelSupersedes && e.FromID == repNew.ID {
			activeSupFromFirst = true
		}
		if e.Relation == memory.RelSupersedes && e.FromID == repNew2.ID {
			activeSupFromSecond = true
		}
	}
	if activeSupFromFirst || !activeSupFromSecond {
		t.Fatalf("expected prior supersedes edge invalidated and new one active, got %+v", activeEdges)
	}

	// 6. AddEdge must NOT resurrect invalidated edge and must return actual persisted edge ID!
	origEdge, err := st.AddEdge(ctx, memory.Edge{
		ID: "edg_keep_id", RepoID: "r1", FromID: repNew.ID, ToID: repNew2.ID,
		Relation: memory.RelRelatesTo, Note: "initial note", ValidFrom: past, ValidTo: later, CreatedAt: past,
	})
	if err != nil {
		t.Fatal(err)
	}
	reimported, err := st.AddEdge(ctx, memory.Edge{
		ID: "edg_other_id", RepoID: "r1", FromID: repNew.ID, ToID: repNew2.ID,
		Relation: memory.RelRelatesTo, Note: "", ValidFrom: mid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reimported.ID != origEdge.ID {
		t.Fatalf("AddEdge returned fabricated ID %q instead of persisted %q", reimported.ID, origEdge.ID)
	}
	if !reimported.ValidTo.Equal(later) {
		t.Fatalf("AddEdge resurrected invalidated edge: valid_to=%v, want %v", reimported.ValidTo, later)
	}
	if reimported.Note != "initial note" {
		t.Fatalf("AddEdge failed to return persisted merged note, got %q", reimported.Note)
	}

	// 7. GraphNeighborhood skips dangling edges and surfaces context errors.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at) VALUES ('edg_dangling', 'r1', ?, 'mem_ghost_node', 'relates_to', 'dangling', '2026-12-01T00:00:00Z', '', '2026-12-01T00:00:00Z')`, repNew2.ID); err != nil {
		t.Fatal(err)
	}
	_, gEdges, err := st.GraphNeighborhood(ctx, "r1", repNew2.ID, 1)
	if err != nil {
		t.Fatalf("GraphNeighborhood failed: %v", err)
	}
	for _, e := range gEdges {
		if e.ID == "edg_dangling" {
			t.Fatal("GraphNeighborhood emitted dangling edge pointing to missing node")
		}
	}

	// 8. matchGlobOrPrefix: '*' is single-level (NOT '**') and brace globs '{a,b}' match cleanly.
	if ok, _ := matchGlobOrPrefix("*", "README.md"); !ok {
		t.Fatal("expected '*' to match top-level README.md")
	}
	if ok, _ := matchGlobOrPrefix("*", "internal/store/sqlite.go"); ok {
		t.Fatal("expected '*' NOT to match nested internal/store/sqlite.go")
	}
	if ok, _ := matchGlobOrPrefix("internal/{store,embed}/sqlite.go", "internal/store/sqlite.go"); !ok {
		t.Fatal("expected brace glob to match internal/store/sqlite.go")
	}
	if ok, _ := matchGlobOrPrefix("internal/{store,embed}/sqlite.go", "internal/cli/cli.go"); ok {
		t.Fatal("expected brace glob NOT to match internal/cli/cli.go")
	}
}

func TestBusyRetryAndCorruptRowSurfacing(t *testing.T) {
	ctx := context.Background()

	// 1. execWithBusyRetry respects ctx.Done() and recognizes SQLITE_LOCKED.
	if !isBusyError(errors.New("SQLITE_LOCKED: database table is locked")) {
		t.Fatal("expected SQLITE_LOCKED to be recognized as retryable busy error")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	attempts := 0
	err := execWithBusyRetry(cancelled, func() error {
		attempts++
		return errors.New("SQLITE_BUSY")
	})
	if !errors.Is(err, context.Canceled) || attempts != 0 {
		t.Fatalf("expected immediate context.Canceled without sleeping, got err=%v attempts=%d", err, attempts)
	}

	// 2. scanRecord surfaces corrupt JSON and corrupt timestamps; ListVectors surfaces corrupt blobs.
	st, err := Open(filepath.Join(t.TempDir(), "corrupt", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	r, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "Corrupt test", PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO record_vectors (record_id, repo_id, model, dims, vector, updated_at) VALUES (?, 'r1', 'm1', 1, X'deadbeef01', '2026-12-01T00:00:00Z')`, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListVectors(ctx, "r1", "m1"); err == nil {
		t.Fatal("expected ListVectors to return error on corrupt vector blob")
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE records SET valid_to = 'not-a-timestamp' WHERE repo_id = 'r1' AND id = ?`, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "r1", r.ID); err == nil {
		t.Fatal("expected Get/scanRecord to return error on corrupt timestamp")
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE records SET valid_to = '', path_globs_json = '{bad-json' WHERE repo_id = 'r1' AND id = ?`, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "r1", r.ID); err == nil {
		t.Fatal("expected Get/scanRecord to return error on corrupt JSON")
	}
}

// TestReadOnlyQueryImmutableContract pins the DSN contract of readOnlyQuery: immutable=1 is only
// used for a quiescent store with no non-empty -wal and no -shm; any existing -shm (active
// wal-index) or non-empty -wal (un-checkpointed frames) falls back to plain mode=ro.
func TestReadOnlyQueryImmutableContract(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "engram.db")
	if err := os.WriteFile(dbPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Quiescent: neither -wal nor -shm exists -> immutable=1 for strict zero-side-effect reads.
	if q := readOnlyQuery(dbPath); !strings.Contains(q, "mode=ro") || !strings.Contains(q, "immutable=1") || !strings.Contains(q, "query_only(1)") {
		t.Fatalf("quiescent readOnlyQuery must carry mode=ro&immutable=1 and query_only(1), got %q", q)
	}

	// 2. An existing -shm (even with a 0-byte -wal) means an active wal-index: no immutable=1.
	if err := os.WriteFile(dbPath+"-wal", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath+"-shm", []byte("wal-index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if q := readOnlyQuery(dbPath); strings.Contains(q, "immutable=1") || !strings.Contains(q, "mode=ro") || !strings.Contains(q, "query_only(1)") {
		t.Fatalf("existing -shm must force mode=ro without immutable=1, got %q", q)
	}

	// 3. A 0-byte -wal with no -shm is still quiescent -> immutable=1.
	if err := os.Remove(dbPath + "-shm"); err != nil {
		t.Fatal(err)
	}
	if q := readOnlyQuery(dbPath); !strings.Contains(q, "immutable=1") {
		t.Fatalf("empty -wal with no -shm is quiescent and must keep immutable=1, got %q", q)
	}

	// 4. A non-empty -wal (even without -shm) holds un-checkpointed frames -> plain mode=ro.
	if err := os.WriteFile(dbPath+"-wal", []byte("frame"), 0o600); err != nil {
		t.Fatal(err)
	}
	if q := readOnlyQuery(dbPath); strings.Contains(q, "immutable=1") || !strings.Contains(q, "mode=ro") {
		t.Fatalf("non-empty -wal must force mode=ro without immutable=1, got %q", q)
	}
}

// TestENGRAM02OpenReadOnlyConcurrentWriter verifies that an OpenReadOnly handle opened while the
// store is quiescent transparently switches off immutable=1 once a writer activates WAL, and that
// concurrent writer/checkpoint cycles never cause SQLITE_CORRUPT, IO errors, or schema mismatches.
func TestENGRAM02OpenReadOnlyConcurrentWriter(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ro-concurrent", "engram.db")

	rw, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := rw.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Before quiescent close",
		PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}

	// Deterministic TOCTOU simulation: open read-only while quiescent, then write after open.
	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	defer func() { _ = ro.Close() }()

	if _, err := ro.Get(ctx, "r1", r1.ID); err != nil {
		t.Fatalf("OpenReadOnly failed to read r1: %v", err)
	}

	rw2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rw2.Close() }()

	r2, err := rw2.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Written after OpenReadOnly",
		PathGlobs: []string{"b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}

	gotR2, err := ro.Get(ctx, "r1", r2.ID)
	if err != nil || gotR2.ID != r2.ID {
		t.Fatalf("OpenReadOnly returned stale immutable snapshot after writer activated WAL: got=%+v err=%v", gotR2, err)
	}

	// Concurrent writer (INSERT + wal_checkpoint(TRUNCATE)) vs repeated OpenReadOnly + List.
	const iterations = 40
	errCh := make(chan error, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < iterations; i++ {
			if _, err := rw2.Insert(ctx, memory.Record{
				RepoID:    "r1",
				Kind:      memory.KindInvariant,
				Summary:   fmt.Sprintf("concurrent-%d", i),
				PathGlobs: []string{"c.go"},
			}); err != nil {
				errCh <- fmt.Errorf("writer insert %d: %w", i, err)
				return
			}
			if i%5 == 0 {
				if _, err := rw2.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
					if !isBusyError(err) {
						errCh <- fmt.Errorf("writer checkpoint %d: %w", i, err)
						return
					}
				}
			}
		}
	}()

	for i := 0; i < iterations; i++ {
		h, err := OpenReadOnly(dbPath)
		if err != nil {
			errCh <- fmt.Errorf("reader OpenReadOnly %d: %w", i, err)
			break
		}
		recs, lerr := h.List(ctx, "r1", ListFilter{Status: memory.StatusActive})
		cerr := h.Close()
		if lerr != nil {
			errCh <- fmt.Errorf("reader List %d: %w", i, lerr)
			break
		}
		if cerr != nil {
			errCh <- fmt.Errorf("reader Close %d: %w", i, cerr)
			break
		}
		if len(recs) < 2 {
			errCh <- fmt.Errorf("reader List %d saw fewer than 2 records: %d", i, len(recs))
			break
		}
	}
	<-done
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestENGRAM03MergeLifecycleReactivateSearch verifies that reactivating a superseded record via
// MergeLifecycle clears valid_to/superseded_by and closes active supersedes edges so List and
// Search(IncludeInactive=false) stay consistent.
func TestENGRAM03MergeLifecycleReactivateSearch(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle-reactivate", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t1 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r1, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindInvariant,
		Summary:   "REACTIVATED_CONSISTENCY_TOKEN",
		PathGlobs: []string{"pkg/r.go"},
		CreatedAt: t1,
		UpdatedAt: t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindInvariant,
		Summary:   "Temporary replacement",
		PathGlobs: []string{"pkg/r.go"},
		CreatedAt: t1,
		UpdatedAt: t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Supersede(ctx, "r1", r1.ID, r2.ID); err != nil {
		t.Fatal(err)
	}
	supR1, err := st.Get(ctx, "r1", r1.ID)
	if err != nil {
		t.Fatal(err)
	}

	reactivateAt := supR1.UpdatedAt.Add(10 * time.Second)
	updated, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:        r1.ID,
		Status:    memory.StatusActive,
		UpdatedAt: reactivateAt,
	})
	if err != nil || !updated {
		t.Fatalf("MergeLifecycle reactivate failed: updated=%v err=%v", updated, err)
	}
	gotR1, err := st.Get(ctx, "r1", r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotR1.Status != memory.StatusActive || gotR1.SupersededBy != "" || !gotR1.ValidTo.IsZero() {
		t.Fatalf("reactivated record kept stale supersede fields: %+v", gotR1)
	}
	activeEdges, err := st.EdgesFor(ctx, "r1", r1.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range activeEdges {
		if e.Relation == memory.RelSupersedes && e.ToID == r1.ID {
			t.Fatalf("expected old supersedes edge closed on reactivation, got %+v", e)
		}
	}
	listed, err := st.List(ctx, "r1", ListFilter{Status: memory.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	foundInList := false
	for _, r := range listed {
		if r.ID == r1.ID {
			foundInList = true
		}
	}
	if !foundInList {
		t.Fatalf("expected reactivated record %s in List(StatusActive)", r1.ID)
	}
	hits, err := st.Search(ctx, "r1", SearchOptions{Query: "REACTIVATED_CONSISTENCY_TOKEN", IncludeInactive: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Record.ID != r1.ID {
		t.Fatalf("expected Search(IncludeInactive=false) to return reactivated %s, got %+v", r1.ID, hits)
	}
}

// TestENGRAM03MergeLifecycleRejectsCycle verifies that MergeLifecycle refuses supersede cycles
// (A superseded by B, then B superseded by A) without mutating B or inserting a cyclic edge.
func TestENGRAM03MergeLifecycleRejectsCycle(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle-cycle", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t1 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	recA, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Cycle node A",
		PathGlobs: []string{"pkg/c.go"},
		CreatedAt: t1,
		UpdatedAt: t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	recB, err := st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Cycle node B",
		PathGlobs: []string{"pkg/c.go"},
		CreatedAt: t1,
		UpdatedAt: t1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           recA.ID,
		Status:       memory.StatusSuperseded,
		SupersededBy: recB.ID,
		UpdatedAt:    t1.Add(10 * time.Second),
	}); err != nil || !ok {
		t.Fatalf("expected A superseded by B to succeed, got ok=%v err=%v", ok, err)
	}
	if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           recB.ID,
		Status:       memory.StatusSuperseded,
		SupersededBy: recA.ID,
		UpdatedAt:    t1.Add(20 * time.Second),
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycle") {
		t.Fatalf("expected MergeLifecycle to reject supersede cycle B->A, got ok=%v err=%v", ok, err)
	}
	gotB, err := st.Get(ctx, "r1", recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotB.Status != memory.StatusActive || gotB.SupersededBy != "" {
		t.Fatalf("rejected cycle merge mutated B: %+v", gotB)
	}
}

// TestENGRAM02OpenReadOnlySeesClosedWriterUpdate verifies the 4-step oracle probe:
// writer inserts r1 and closes -> OpenReadOnly reads r1 -> writer inserts r2 and closes
// (removing -wal/-shm) -> the SAME long-lived read-only handle must observe r2.
func TestENGRAM02OpenReadOnlySeesClosedWriterUpdate(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ro-closed-writer", "engram.db")

	w1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := w1.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "First record before close",
		PathGlobs: []string{"a.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	defer func() { _ = ro.Close() }()

	if _, err := ro.Get(ctx, "r1", r1.ID); err != nil {
		t.Fatalf("expected ro.Get(r1) to succeed: %v", err)
	}

	// Second writer inserts r2 and closes cleanly, checkpointing and deleting -wal/-shm.
	w2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := w2.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindDecision,
		Summary:   "Second record after writer close",
		PathGlobs: []string{"b.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after writer Close(), stat err=%v", suffix, err)
		}
	}

	gotR2, err := ro.Get(ctx, "r1", r2.ID)
	if err != nil || gotR2.ID != r2.ID {
		t.Fatalf("same OpenReadOnly handle failed to see r2 after closed writer: got=%+v err=%v", gotR2, err)
	}
}

// TestENGRAM02SharedReadOnlyConcurrentUpgradeAndClose exercises multiple goroutines sharing
// one OpenReadOnly *Store while a writer activates WAL and another goroutine closes the Store.
func TestENGRAM02SharedReadOnlyConcurrentUpgradeAndClose(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 10; round++ {
		dbPath := filepath.Join(t.TempDir(), fmt.Sprintf("ro-race-%d", round), "engram.db")
		w, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		r1, err := w.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   "Seed record",
			PathGlobs: []string{"a.go"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		ro, err := OpenReadOnly(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ro.Get(ctx, "r1", r1.ID); err != nil {
			t.Fatal(err)
		}

		w2, err := Open(dbPath)
		if err != nil {
			_ = ro.Close()
			t.Fatal(err)
		}
		// Activate WAL so readers race into upgradeReadOnlyWAL().
		if _, err := w2.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   "Trigger WAL upgrade",
			PathGlobs: []string{"b.go"},
		}); err != nil {
			_ = w2.Close()
			_ = ro.Close()
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 5; i++ {
					_, _ = ro.List(ctx, "r1", ListFilter{Status: memory.StatusActive})
					_, _ = ro.Get(ctx, "r1", r1.ID)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := ro.Close(); err != nil {
				t.Errorf("concurrent Close failed: %v", err)
			}
		}()
		close(start)
		wg.Wait()

		// After Close(), roDB must be nil and further upgrade/Get/Close must stay closed & idempotent.
		if roDB := ro.roDB.Load(); roDB != nil {
			t.Fatalf("round %d: expected roDB=nil after Close, got %v", round, roDB)
		}
		if _, err := ro.Get(ctx, "r1", r1.ID); !errors.Is(err, sql.ErrConnDone) {
			t.Fatalf("round %d: expected ErrConnDone from Get after Close, got %v", round, err)
		}
		if err := ro.upgradeReadOnlyWAL(); !errors.Is(err, sql.ErrConnDone) {
			t.Fatalf("round %d: expected ErrConnDone from upgradeReadOnlyWAL after Close, got %v", round, err)
		}
		if err := ro.Close(); err != nil {
			t.Fatalf("round %d: second Close failed: %v", round, err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestENGRAM03MergeLifecycleExplicitValidToAndColumnCycles covers oracle triggers A and B:
// A: reactivating A with a non-zero ValidTo must still clear SupersededBy and close edge B->A.
// B: active+non-zero ValidTo and archived MergeLifecycle must reject cyclic SupersededBy values.
func TestENGRAM03MergeLifecycleExplicitValidToAndColumnCycles(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("trigger_a_reactivate_with_nonzero_valid_to", func(t *testing.T) {
		st, err := Open(filepath.Join(t.TempDir(), "trigger-a", "engram.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		recA, err := st.Insert(ctx, memory.Record{
			RepoID: "r1", Kind: memory.KindDecision, Summary: "Node A", PathGlobs: []string{"a.go"}, CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		recB, err := st.Insert(ctx, memory.Record{
			RepoID: "r1", Kind: memory.KindDecision, Summary: "Node B", PathGlobs: []string{"b.go"}, CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Supersede(ctx, "r1", recA.ID, recB.ID); err != nil {
			t.Fatal(err)
		}
		supA, err := st.Get(ctx, "r1", recA.ID)
		if err != nil {
			t.Fatal(err)
		}

		updAt := supA.UpdatedAt.Add(10 * time.Second)
		vt := updAt.Add(24 * time.Hour)
		ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
			ID:        recA.ID,
			Status:    memory.StatusActive,
			ValidTo:   vt,
			UpdatedAt: updAt,
		})
		if err != nil || !ok {
			t.Fatalf("MergeLifecycle reactivate with non-zero ValidTo failed: ok=%v err=%v", ok, err)
		}
		gotA, err := st.Get(ctx, "r1", recA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if gotA.Status != memory.StatusActive || gotA.SupersededBy != "" {
			t.Fatalf("expected active A with cleared SupersededBy, got %+v", gotA)
		}
		edges, err := st.EdgesFor(ctx, "r1", recA.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		foundClosed := false
		for _, e := range edges {
			if e.Relation == memory.RelSupersedes && e.FromID == recB.ID && e.ToID == recA.ID {
				if e.ValidTo.IsZero() {
					t.Fatalf("expected edge B->A closed (valid_to != ''), got %+v", e)
				}
				foundClosed = true
			}
		}
		if !foundClosed {
			t.Fatalf("expected historical edge B->A to exist and be closed, got %+v", edges)
		}
	})

	t.Run("trigger_b_reject_column_cycles_on_active_and_archived", func(t *testing.T) {
		st, err := Open(filepath.Join(t.TempDir(), "trigger-b", "engram.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		recA, err := st.Insert(ctx, memory.Record{
			RepoID: "r1", Kind: memory.KindDecision, Summary: "A", PathGlobs: []string{"a.go"}, CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		recB, err := st.Insert(ctx, memory.Record{
			RepoID: "r1", Kind: memory.KindDecision, Summary: "B", PathGlobs: []string{"b.go"}, CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		recC, err := st.Insert(ctx, memory.Record{
			RepoID: "r1", Kind: memory.KindDecision, Summary: "C", PathGlobs: []string{"c.go"}, CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
			ID: recB.ID, Status: memory.StatusSuperseded, SupersededBy: recA.ID, UpdatedAt: t0.Add(10 * time.Second),
		}); err != nil || !ok {
			t.Fatalf("B superseded by A failed: ok=%v err=%v", ok, err)
		}
		if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
			ID: recC.ID, Status: memory.StatusSuperseded, SupersededBy: recB.ID, UpdatedAt: t0.Add(20 * time.Second),
		}); err != nil || !ok {
			t.Fatalf("C superseded by B failed: ok=%v err=%v", ok, err)
		}

		updAt := t0.Add(30 * time.Second)
		if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
			ID:           recA.ID,
			Status:       memory.StatusActive,
			ValidTo:      updAt.Add(24 * time.Hour),
			SupersededBy: recC.ID,
			UpdatedAt:    updAt,
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycle") {
			t.Fatalf("expected active+ValidTo cyclic SupersededBy C rejected, got ok=%v err=%v", ok, err)
		}
		if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
			ID:           recA.ID,
			Status:       memory.StatusArchived,
			SupersededBy: recB.ID,
			UpdatedAt:    updAt,
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycle") {
			t.Fatalf("expected archived cyclic SupersededBy B rejected, got ok=%v err=%v", ok, err)
		}

		gotA, err := st.Get(ctx, "r1", recA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if gotA.Status != memory.StatusActive || gotA.SupersededBy != "" || !gotA.ValidTo.IsZero() {
			t.Fatalf("rejected column-cycle merges mutated A: %+v", gotA)
		}
	})
}

func TestENGRAM02UpgradeReadOnlyWALRejectsSymlink(t *testing.T) {
	ctx := context.Background()

	t.Run("main_db_replaced_with_symlink", func(t *testing.T) {
		dir := t.TempDir()
		dbA := filepath.Join(dir, "store-a", "engram.db")
		dbB := filepath.Join(dir, "store-b", "engram.db")

		wA, err := Open(dbA)
		if err != nil {
			t.Fatal(err)
		}
		recA, err := wA.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   "Record in store A",
			PathGlobs: []string{"a.go"},
		})
		if err != nil {
			_ = wA.Close()
			t.Fatal(err)
		}
		if err := wA.Close(); err != nil {
			t.Fatal(err)
		}

		wB, err := Open(dbB)
		if err != nil {
			t.Fatal(err)
		}
		recB, err := wB.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   "SENTINEL_IN_EXTERNAL_DB_B",
			PathGlobs: []string{"b.go"},
		})
		if err != nil {
			_ = wB.Close()
			t.Fatal(err)
		}
		if err := wB.Close(); err != nil {
			t.Fatal(err)
		}

		ro, err := OpenReadOnly(dbA)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ro.Close() }()
		if !ro.roImmutable.Load() {
			t.Fatal("expected quiescent store A to open with immutable=1")
		}
		if got, err := ro.Get(ctx, "r1", recA.ID); err != nil || got.Summary != recA.Summary {
			t.Fatalf("initial read of A failed: got=%+v err=%v", got, err)
		}

		// Replace store A's main DB with a symlink pointing to external store B.
		if err := os.Rename(dbA, dbA+".orig"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dbB, dbA); err != nil {
			t.Fatal(err)
		}

		got, err := ro.Get(ctx, "r1", recB.ID)
		if err == nil {
			t.Fatalf("expected symlink error after replacing main DB with symlink to B, but read record: %+v", got)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "symbolic link") {
			t.Fatalf("expected symbolic link error, got: %v", err)
		}
		if !ro.roImmutable.Load() {
			t.Fatal("failed upgrade must leave roImmutable unchanged")
		}
	})

	t.Run("wal_sidecar_replaced_with_symlink", func(t *testing.T) {
		dir := t.TempDir()
		dbA := filepath.Join(dir, "store-a", "engram.db")
		extWAL := filepath.Join(dir, "external.wal")

		wA, err := Open(dbA)
		if err != nil {
			t.Fatal(err)
		}
		recA, err := wA.Insert(ctx, memory.Record{
			RepoID:    "r1",
			Kind:      memory.KindDecision,
			Summary:   "Record in store A",
			PathGlobs: []string{"a.go"},
		})
		if err != nil {
			_ = wA.Close()
			t.Fatal(err)
		}
		if err := wA.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extWAL, []byte("non-empty external wal placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}

		ro, err := OpenReadOnly(dbA)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ro.Close() }()
		if !ro.roImmutable.Load() {
			t.Fatal("expected quiescent store A to open with immutable=1")
		}
		if _, err := ro.Get(ctx, "r1", recA.ID); err != nil {
			t.Fatalf("initial read of A failed: %v", err)
		}

		if err := os.Symlink(extWAL, dbA+"-wal"); err != nil {
			t.Fatal(err)
		}

		if _, err := ro.Get(ctx, "r1", recA.ID); err == nil {
			t.Fatal("expected symlink error after replacing -wal sidecar with symlink")
		} else if !strings.Contains(strings.ToLower(err.Error()), "symbolic link") {
			t.Fatalf("expected symbolic link error for -wal sidecar, got: %v", err)
		}
		if !ro.roImmutable.Load() {
			t.Fatal("failed upgrade must leave roImmutable unchanged")
		}
	})
}

func TestENGRAM03MergeLifecycleArchivedReparentSyncsEdges(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "archived-reparent", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	recA, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "A", PathGlobs: []string{"a.go"}, CreatedAt: t0, UpdatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	recB, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "B", PathGlobs: []string{"b.go"}, CreatedAt: t0, UpdatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	recC, err := st.Insert(ctx, memory.Record{
		RepoID: "r1", Kind: memory.KindDecision, Summary: "C", PathGlobs: []string{"c.go"}, CreatedAt: t0, UpdatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}

	if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           recA.ID,
		Status:       memory.StatusSuperseded,
		SupersededBy: recB.ID,
		UpdatedAt:    t0.Add(10 * time.Second),
	}); err != nil || !ok {
		t.Fatalf("Merge A(superseded, B) failed: ok=%v err=%v", ok, err)
	}

	reparentAt := t0.Add(20 * time.Second)
	if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           recA.ID,
		Status:       memory.StatusArchived,
		SupersededBy: recC.ID,
		UpdatedAt:    reparentAt,
	}); err != nil || !ok {
		t.Fatalf("Merge A(archived, C) failed: ok=%v err=%v", ok, err)
	}

	gotA, err := st.Get(ctx, "r1", recA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Status != memory.StatusArchived || gotA.SupersededBy != recC.ID {
		t.Fatalf("expected A archived with SupersededBy=%s, got %+v", recC.ID, gotA)
	}

	openEdges, err := st.EdgesFor(ctx, "r1", recA.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	hasOpenCA := false
	for _, e := range openEdges {
		if e.Relation == memory.RelSupersedes && e.FromID == recB.ID && e.ToID == recA.ID {
			t.Fatalf("stale open supersedes edge B->A survived archived reparent to C: %+v", e)
		}
		if e.Relation == memory.RelSupersedes && e.FromID == recC.ID && e.ToID == recA.ID {
			hasOpenCA = true
		}
	}
	if !hasOpenCA {
		t.Fatalf("expected open supersedes edge C->A after archived reparent, got %+v", openEdges)
	}

	allEdges, err := st.EdgesFor(ctx, "r1", recA.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	hasClosedBA := false
	for _, e := range allEdges {
		if e.Relation == memory.RelSupersedes && e.FromID == recB.ID && e.ToID == recA.ID && e.ValidTo.Equal(reparentAt) {
			hasClosedBA = true
		}
	}
	if !hasClosedBA {
		t.Fatalf("expected historical edge B->A closed at %v, got %+v", reparentAt, allEdges)
	}

	if ok, err := st.MergeLifecycle(ctx, "r1", memory.Record{
		ID:           recB.ID,
		Status:       memory.StatusSuperseded,
		SupersededBy: recA.ID,
		UpdatedAt:    t0.Add(30 * time.Second),
	}); err != nil || !ok {
		t.Fatalf("expected acyclic Merge B(superseded, A) to succeed after archived reparent, got ok=%v err=%v", ok, err)
	}
	gotB, err := st.Get(ctx, "r1", recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotB.Status != memory.StatusSuperseded || gotB.SupersededBy != recA.ID {
		t.Fatalf("expected B superseded by A, got %+v", gotB)
	}
}
