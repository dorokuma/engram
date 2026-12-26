package memory

import "testing"

func TestRecordValidate(t *testing.T) {
	valid := Record{
		ID:        "mem_01",
		Kind:      KindInvariant,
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
}
