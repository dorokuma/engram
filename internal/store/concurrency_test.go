package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestStoreConcurrentMultiHandleWAL(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "shared", "engram.db")

	const workers = 6
	const perWorker = 8

	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			st, err := Open(dbPath)
			if err != nil {
				errs <- fmt.Errorf("worker %d open: %w", workerID, err)
				return
			}
			defer st.Close()

			for i := 0; i < perWorker; i++ {
				rec, err := st.Insert(ctx, memory.Record{
					RepoID:     "repo_concurrent",
					Kind:       memory.KindPitfall,
					Summary:    fmt.Sprintf("Concurrent worker %d entry %d about WAL busy_timeout", workerID, i),
					CommitSHA:  "abc1234",
					BranchHint: fmt.Sprintf("wt-%d", workerID),
					PathGlobs:  []string{"internal/store/**"},
				})
				if err != nil {
					errs <- fmt.Errorf("worker %d insert %d: %w", workerID, i, err)
					return
				}
				if _, err := st.Search(ctx, "repo_concurrent", SearchOptions{
					Paths: []string{"internal/store/sqlite.go"},
					Query: "busy_timeout",
					Limit: 5,
				}); err != nil {
					errs <- fmt.Errorf("worker %d search %d: %w", workerID, i, err)
					return
				}
				if i%3 == 0 {
					if _, err := st.Reanchor(ctx, "repo_concurrent", rec.ID, "def5678", "main", nil); err != nil {
						errs <- fmt.Errorf("worker %d reanchor %d: %w", workerID, i, err)
						return
					}
				}
			}
		}(w)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	verifyStore, err := Open(dbPath)
	if err != nil {
		t.Fatalf("final Open: %v", err)
	}
	defer verifyStore.Close()

	all, err := verifyStore.List(ctx, "repo_concurrent", ListFilter{})
	if err != nil {
		t.Fatalf("final List: %v", err)
	}
	if len(all) != workers*perWorker {
		t.Fatalf("expected %d records after concurrent inserts, got %d", workers*perWorker, len(all))
	}
}
