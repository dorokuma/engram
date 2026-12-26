package memory

import (
	"testing"
	"time"
)

func TestRecordValidateAndBiTemporal(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	t2 := t1.Add(24 * time.Hour)

	valid := Record{
		ID:         "mem_01",
		RepoID:     "repo_abc",
		Kind:       KindInvariant,
		Status:     StatusActive,
		Summary:    "SQLite connections must enable WAL and busy_timeout",
		CommitSHA:  "abc1234",
		PathGlobs:  []string{"internal/store/**"},
		Confidence: 0.9,
		ValidFrom:  t0,
		ValidTo:    t2,
		CreatedAt:  t0,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid record, got error: %v", err)
	}
	if !valid.ValidAt(t1) {
		t.Fatal("expected record to be valid at t1")
	}
	if valid.ValidAt(t0.Add(-time.Second)) {
		t.Fatal("expected record invalid before valid_from")
	}
	if valid.ValidAt(t2) {
		t.Fatal("expected record invalid at valid_to boundary")
	}

	if _, err := NormalizeDetailLevel("index"); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeDetailLevel("bogus"); err == nil {
		t.Fatal("expected invalid detail_level error")
	}
	if !RelSupersedes.Valid() || Relation("bogus").Valid() {
		t.Fatal("unexpected relation validation result")
	}
}

func TestNormalizePathAndEstimateTokens(t *testing.T) {
	if got := NormalizePath("./internal/store//sqlite.go"); got != "internal/store/sqlite.go" {
		t.Fatalf("unexpected normalized path: %q", got)
	}
	if got := NormalizePath("."); got != "**" {
		t.Fatalf("expected '.' to normalize to '**', got %q", got)
	}
	if EstimateTokens("") != 0 {
		t.Fatal("empty string should have 0 tokens")
	}
	if EstimateTokens("hello world") < 2 {
		t.Fatal("expected >= 2 tokens for ASCII sample")
	}
	if EstimateTokens("凭据零落盘红线") < 4 {
		t.Fatal("expected >= 4 tokens for CJK sample")
	}
}
