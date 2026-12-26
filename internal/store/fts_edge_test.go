package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestStoreFTSSpecialCharactersAndEmptyQueries(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "edge", "engram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_, err = st.Insert(ctx, memory.Record{
		RepoID:    "r1",
		Kind:      memory.KindPitfall,
		Summary:   "Avoid SQLite \"quoted\" OR NOT syntax crashes in query-parser!",
		Detail:    "Handle C++ / foo-bar / (a:b) safely",
		PathGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hostile FTS5 punctuation queries must never error.
	for _, q := range []string{`"unclosed quote`, `foo-bar:baz (OR NOT *)`, `///---:::`, `sqlite "quoted"`} {
		if _, err := st.Search(ctx, "r1", SearchOptions{Query: q}); err != nil {
			t.Fatalf("Search failed on query %q: %v", q, err)
		}
	}

	// Empty paths + empty query returns repo active memories cleanly.
	all, err := st.Search(ctx, "r1", SearchOptions{})
	if err != nil || len(all) != 1 {
		t.Fatalf("expected 1 record on empty search, got %d (err=%v)", len(all), err)
	}
}
