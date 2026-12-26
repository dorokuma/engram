package memory

import (
	"math"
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
	if got := NormalizePath("//etc/passwd"); got != "etc/passwd" {
		t.Fatalf("expected '//etc/passwd' to trim all leading slashes, got %q", got)
	}
	if got := NormalizePath("//"); got != "" {
		t.Fatalf("expected '//' to normalize to empty string, got %q", got)
	}
	if got := NormalizePath("/./foo/*"); got != "foo/*" {
		t.Fatalf("expected '/./foo/*' to normalize to 'foo/*', got %q", got)
	}
	if got := NormalizePath("internal/{store,embed}/sqlite.go"); got != "internal/{store,embed}/sqlite.go" {
		t.Fatalf("expected brace glob preserved, got %q", got)
	}
	if got := NormalizePath("foo/*/.."); got != "foo/*/.." {
		t.Fatalf("expected trailing glob traversal preserved for validation, got %q", got)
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

func TestRecordValidateHardening(t *testing.T) {
	base := func() Record {
		return Record{
			Kind:      KindDecision,
			Status:    StatusActive,
			Summary:   "Valid summary",
			PathGlobs: []string{"internal/store/sqlite.go"},
		}
	}

	badPaths := []string{
		"/etc/passwd",
		"//etc/passwd",
		"//",
		"/./foo/*",
		`\etc\passwd`,
		"..",
		"../secret.go",
		"a/../../secret.go",
		"foo/*/..",
		"*/..",
		"internal/{store,embed}/..",
		"foo/../bar/*",
		"./",
		"   ",
	}
	for _, p := range badPaths {
		r := base()
		r.PathGlobs = []string{p}
		if err := r.Validate(); err == nil {
			t.Errorf("expected Validate() to reject PathGlob %q", p)
		}
	}

	goodPaths := []string{
		"internal/store/sqlite.go",
		"./internal/store/sqlite.go",
		"internal/{store,embed}/sqlite.go",
		"**",
		"*",
		".",
	}
	for _, p := range goodPaths {
		r := base()
		r.PathGlobs = []string{p}
		if err := r.Validate(); err != nil {
			t.Errorf("expected Validate() to accept PathGlob %q, got %v", p, err)
		}
	}

	// SymbolAnchors path validation.
	for _, badAnc := range []string{"", "../outside.go", "/etc/passwd", "//etc/passwd", "foo/*/..", "*/.."} {
		r := base()
		r.SymbolAnchors = []SymbolAnchor{{Path: badAnc, Symbol: "Foo"}}
		if err := r.Validate(); err == nil {
			t.Errorf("expected Validate() to reject SymbolAnchor path %q", badAnc)
		}
	}
	validAnc := base()
	validAnc.SymbolAnchors = []SymbolAnchor{{Path: "internal/store/sqlite.go", Symbol: "Open"}}
	if err := validAnc.Validate(); err != nil {
		t.Fatalf("expected valid SymbolAnchor to pass, got %v", err)
	}

	// Confidence validation & EffectiveConfidence safety against NaN/Inf/out-of-range.
	for _, c := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.5, 1.01} {
		r := base()
		r.Confidence = c
		if err := r.Validate(); err == nil {
			t.Errorf("expected Validate() to reject confidence %v", c)
		}
		if eff := r.EffectiveConfidence(); math.IsNaN(eff) || math.IsInf(eff, 0) || eff != 1.0 {
			t.Errorf("expected EffectiveConfidence(%v) == 1.0, got %v", c, eff)
		}
	}
	rZero := base()
	rZero.Confidence = 0
	if err := rZero.Validate(); err != nil {
		t.Fatalf("expected unset confidence 0 to pass Validate(), got %v", err)
	}
	if rZero.EffectiveConfidence() != 1.0 {
		t.Fatalf("expected EffectiveConfidence(0) == 1.0, got %v", rZero.EffectiveConfidence())
	}
}

func TestEdgeValidAt(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	t2 := t1.Add(time.Hour)

	active := Edge{ValidFrom: t0}
	if !active.ValidAt(time.Time{}) || !active.ValidAt(t0) || !active.ValidAt(t2) {
		t.Fatal("expected active edge to be valid at zero/t0/t2")
	}
	if active.ValidAt(t0.Add(-time.Second)) {
		t.Fatal("expected edge invalid before valid_from")
	}

	closed := Edge{ValidFrom: t0, ValidTo: t2}
	if closed.ValidAt(time.Time{}) {
		t.Fatal("expected closed edge invalid at zero time")
	}
	if !closed.ValidAt(t1) {
		t.Fatal("expected closed edge valid between valid_from and valid_to")
	}
	if closed.ValidAt(t2) || closed.ValidAt(t2.Add(time.Second)) {
		t.Fatal("expected closed edge invalid at/after valid_to")
	}
}
