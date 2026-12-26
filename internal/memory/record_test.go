package memory

import "testing"

func TestRecordValidate(t *testing.T) {
	valid := Record{
		ID:        "mem_01",
		RepoID:    "repo_abc",
		Kind:      KindInvariant,
		Status:    StatusActive,
		Summary:   "SQLite connections must enable WAL and busy_timeout",
		CommitSHA: "abc1234",
		PathGlobs: []string{"internal/store/**"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid record, got error: %v", err)
	}

	invalidKind := valid
	invalidKind.Kind = Kind("unknown")
	if err := invalidKind.Validate(); err == nil {
		t.Fatal("expected error for invalid kind")
	}

	noPaths := valid
	noPaths.PathGlobs = nil
	if err := noPaths.Validate(); err == nil {
		t.Fatal("expected error when path anchors are missing")
	}

	escape := valid
	escape.PathGlobs = []string{"../etc/passwd"}
	if err := escape.Validate(); err == nil {
		t.Fatal("expected error for parent path traversal")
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
