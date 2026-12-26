package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/memory"
)

func BenchmarkStoreFourChannelRRF1000(b *testing.B) {
	ctx := context.Background()
	st, err := Open(filepath.Join(b.TempDir(), "bench", "engram.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	emb := embed.NewLocalHash(256)
	kinds := []memory.Kind{memory.KindDecision, memory.KindPitfall, memory.KindInvariant, memory.KindDeadEnd}
	for i := 0; i < 1000; i++ {
		rec, err := st.Insert(ctx, memory.Record{
			RepoID:    "bench_repo",
			Kind:      kinds[i%len(kinds)],
			Summary:   fmt.Sprintf("Subsystem %d rule about SQLite WAL busy_timeout and signature verification #%d", i%25, i),
			Detail:    "Detailed architectural note covering concurrency, backoff, and isolation invariants",
			PathGlobs: []string{fmt.Sprintf("internal/mod%d/**", i%25)},
			Symbols:   []string{fmt.Sprintf("Handler%d", i%50)},
		})
		if err != nil {
			b.Fatal(err)
		}
		v, _ := emb.Embed(ctx, rec.Summary+" "+rec.Detail)
		if err := st.PutVector(ctx, "bench_repo", rec.ID, emb.Name(), v); err != nil {
			b.Fatal(err)
		}
	}

	qVec, _ := emb.Embed(ctx, "SQLite WAL busy_timeout verification")
	opts := SearchOptions{
		Paths:        []string{"internal/mod7/service.go"},
		Query:        "busy_timeout verification",
		QueryVector:  qVec,
		VectorModel:  emb.Name(),
		IncludeGraph: true,
		Limit:        10,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hits, err := st.Search(ctx, "bench_repo", opts)
		if err != nil || len(hits) == 0 {
			b.Fatalf("bench search failed: len=%d err=%v", len(hits), err)
		}
	}
}
