package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestStoreIsolationRankingAndLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "engram", "engram.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// Verify 0700 dir and 0600 file permissions.
	if info, err := os.Stat(filepath.Dir(dbPath)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected store dir perm 0700, got %v (err=%v)", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(dbPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected db file perm 0600, got %v (err=%v)", info.Mode().Perm(), err)
	}

	r1, err := st.Insert(ctx, memory.Record{
		RepoID:     "repo_alpha",
		Kind:       memory.KindInvariant,
		Summary:    "SQLite WAL 必须开启 busy_timeout 防止并发锁冲突",
		Detail:     "多 worktree 共享数据库时需设置 PRAGMA busy_timeout=5000",
		CommitSHA:  "1111111",
		BranchHint: "main",
		PathGlobs:  []string{"internal/store/**"},
		Symbols:    []string{"Open"},
		Tags:       []string{"sqlite", "concurrency"},
	})
	if err != nil {
		t.Fatalf("insert r1: %v", err)
	}

	r2, err := st.Insert(ctx, memory.Record{
		RepoID:     "repo_alpha",
		Kind:       memory.KindDeadEnd,
		Summary:    "Tried CGO go-sqlite3 but broke static cross-compilation",
		CommitSHA:  "2222222",
		BranchHint: "feat/storage",
		PathGlobs:  []string{"internal/store/sqlite.go"},
	})
	if err != nil {
		t.Fatalf("insert r2: %v", err)
	}

	// Record in a different repository must never leak into repo_alpha queries.
	_, err = st.Insert(ctx, memory.Record{
		RepoID:    "repo_beta",
		Kind:      memory.KindPitfall,
		Summary:   "Other repo secret note about internal/store",
		CommitSHA: "9999999",
		PathGlobs: []string{"internal/store/**"},
	})
	if err != nil {
		t.Fatalf("insert repo_beta: %v", err)
	}

	// Search by path + CJK query in repo_alpha.
	hits, err := st.Search(ctx, "repo_alpha", SearchOptions{
		Paths:  []string{"internal/store/sqlite.go"},
		Query:  "并发锁",
		Branch: "main",
	})
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 repo_alpha hits, got %d", len(hits))
	}
	if hits[0].Record.ID != r1.ID {
		t.Fatalf("expected CJK invariant match %s first, got %s", r1.ID, hits[0].Record.ID)
	}
	for _, h := range hits {
		if h.Record.RepoID != "repo_alpha" {
			t.Fatalf("cross-repo isolation violated: got %s", h.Record.RepoID)
		}
	}

	// Supersede r2 with r1 and verify inactive records are excluded from default search.
	if err := st.Supersede(ctx, "repo_alpha", r2.ID, r1.ID); err != nil {
		t.Fatalf("supersede failed: %v", err)
	}
	activeHits, err := st.Search(ctx, "repo_alpha", SearchOptions{
		Paths: []string{"internal/store/sqlite.go"},
	})
	if err != nil {
		t.Fatalf("search after supersede: %v", err)
	}
	if len(activeHits) != 1 || activeHits[0].Record.ID != r1.ID {
		t.Fatalf("expected only active r1 after supersede, got %+v", activeHits)
	}

	// Archive r1 and verify empty active results.
	if err := st.Archive(ctx, "repo_alpha", r1.ID); err != nil {
		t.Fatalf("archive failed: %v", err)
	}
	afterArchive, err := st.Search(ctx, "repo_alpha", SearchOptions{
		Paths: []string{"internal/store/sqlite.go"},
	})
	if err != nil {
		t.Fatalf("search after archive: %v", err)
	}
	if len(afterArchive) != 0 {
		t.Fatalf("expected 0 active hits after archive, got %d", len(afterArchive))
	}
}
