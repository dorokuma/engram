package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/memory"
)

func TestSchemaV1ToV2MigrationZeroLoss(t *testing.T) {
	ctx := context.Background()
	legacyDir := filepath.Join(t.TempDir(), "legacy")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(legacyDir, "engram.db")
	// Manually build an authentic v1 database before opening with v2 Store.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v1DDL := []string{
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
		`INSERT INTO records VALUES ('mem_old', 'r1', 'decision', 'superseded', 'Legacy v1 decision', '', 'aaa1111', 'main', '["pkg/**"]', '[]', '[]', 'mem_new', '2026-12-01T00:00:00Z', '2026-12-05T00:00:00Z');`,
		`INSERT INTO records VALUES ('mem_new', 'r1', 'decision', 'active', 'Modern v2 decision', '', 'bbb2222', 'main', '["pkg/**"]', '[]', '[]', '', '2026-12-05T00:00:00Z', '2026-12-05T00:00:00Z');`,
		`INSERT INTO records_fts VALUES ('mem_old', 'r1', 'Legacy v1 decision', '', 'pkg/**', '', '');`,
		`INSERT INTO records_fts VALUES ('mem_new', 'r1', 'Modern v2 decision', '', 'pkg/**', '', '');`,
	}
	for _, stmt := range v1DDL {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("v1 ddl %s: %v", stmt, err)
		}
	}
	_ = rawDB.Close()

	// Open with v2 Store -> auto-migrates seamlessly!
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v1 db failed: %v", err)
	}
	defer st.Close()

	rep, err := st.CheckIntegrity(ctx, "r1", "")
	if err != nil || !rep.SQLiteIntegrityOK || rep.SchemaVersion != "3" || !rep.FTSInSync {
		t.Fatalf("unexpected migrated integrity report: %+v err=%v", rep, err)
	}
	// Bi-temporal point-in-time query on Dec 3 must return mem_old (valid Dec 1..Dec 5) and NOT mem_new!
	asOf := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	hits, err := st.Search(ctx, "r1", SearchOptions{AsOf: asOf})
	if err != nil || len(hits) != 1 || hits[0].Record.ID != "mem_old" {
		t.Fatalf("bi-temporal as_of query failed: hits=%+v err=%v", hits, err)
	}
	// Legacy superseded_by must be migrated into record_edges.
	edges, err := st.EdgesFor(ctx, "r1", "mem_new", false)
	if err != nil || len(edges) != 1 || edges[0].Relation != memory.RelSupersedes || edges[0].ToID != "mem_old" {
		t.Fatalf("expected migrated supersedes edge, got %+v err=%v", edges, err)
	}
}

func TestFourChannelRRFGraphAndTimeline(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "rrf", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	emb := embed.NewLocalHash(256)
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	r1, err := st.Insert(ctx, memory.Record{
		RepoID: "repo1", Kind: memory.KindInvariant,
		Summary:   "SignatureCheck must run constant time comparison",
		PathGlobs: []string{"internal/auth/verify.go"},
		Symbols:   []string{"SignatureCheck"},
		CreatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.Insert(ctx, memory.Record{
		RepoID: "repo1", Kind: memory.KindPitfall,
		Summary:   "Avoid caching unverified header claims in middleware",
		PathGlobs: []string{"internal/http/middleware.go"},
		CreatedAt: t0.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	r3, err := st.Insert(ctx, memory.Record{
		RepoID: "repo1", Kind: memory.KindDecision,
		Summary:   "Use Ed25519 keys for service-to-service auth",
		PathGlobs: []string{"internal/auth/keys.go"},
		CreatedAt: t0.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Store vectors for all 3 records.
	for _, r := range []memory.Record{r1, r2, r3} {
		v, _ := emb.Embed(ctx, r.Summary+" "+r.Detail)
		if err := st.PutVector(ctx, "repo1", r.ID, emb.Name(), v); err != nil {
			t.Fatal(err)
		}
	}

	// Link r1 -> r2 via depends_on so 1-hop graph proximity surfaces r2 when querying r1!
	if _, err := st.AddEdge(ctx, memory.Edge{
		RepoID: "repo1", FromID: r1.ID, ToID: r2.ID, Relation: memory.RelDependsOn, Note: "middleware relies on SignatureCheck",
	}); err != nil {
		t.Fatal(err)
	}

	qVec, _ := emb.Embed(ctx, "constant time signature verification")
	hits, err := st.Search(ctx, "repo1", SearchOptions{
		Paths:        []string{"internal/auth/verify.go"},
		Query:        "signature comparison",
		QueryVector:  qVec,
		VectorModel:  emb.Name(),
		IncludeGraph: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) < 2 || hits[0].Record.ID != r1.ID {
		t.Fatalf("expected r1 first plus graph neighbor r2, got %+v", hits)
	}
	foundR2ViaGraph := false
	for _, h := range hits {
		if h.Record.ID == r2.ID {
			for _, ch := range h.Channels {
				if ch == "graph" {
					foundR2ViaGraph = true
				}
			}
		}
	}
	if !foundR2ViaGraph {
		t.Fatalf("expected r2 to be surfaced via 1-hop graph channel, hits=%+v", hits)
	}

	// Timeline around r2 with before=1, after=1 returns [r1, r2, r3].
	tl, err := st.Timeline(ctx, "repo1", TimelineOptions{AnchorID: r2.ID, Before: 1, After: 1})
	if err != nil || len(tl) != 3 || tl[0].ID != r1.ID || tl[1].ID != r2.ID || tl[2].ID != r3.ID {
		t.Fatalf("unexpected timeline: %+v err=%v", tl, err)
	}

	// GraphNeighborhood around r1 returns r1 and r2 + 1 edge.
	nodes, edges, err := st.GraphNeighborhood(ctx, "repo1", r1.ID, 2)
	if err != nil || len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("unexpected neighborhood: nodes=%d edges=%d err=%v", len(nodes), len(edges), err)
	}

	// Access reinforcement increments access_count.
	if err := st.RecordAccess(ctx, "repo1", []string{r1.ID}); err != nil {
		t.Fatal(err)
	}
	after, _ := st.Get(ctx, "repo1", r1.ID)
	if after.AccessCount != 1 {
		t.Fatalf("expected access_count=1, got %d", after.AccessCount)
	}
}
