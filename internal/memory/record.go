package memory

import (
	"errors"
	"fmt"
	"math"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind classifies an engineering memory record anchored to Git history.
type Kind string

const (
	KindDecision  Kind = "decision"
	KindPitfall   Kind = "pitfall"
	KindInvariant Kind = "invariant"
	KindDeadEnd   Kind = "dead_end"
)

// Valid reports whether k is a supported memory classification.
func (k Kind) Valid() bool {
	switch k {
	case KindDecision, KindPitfall, KindInvariant, KindDeadEnd:
		return true
	default:
		return false
	}
}

// Status tracks the lifecycle of a memory record.
type Status string

const (
	StatusActive     Status = "active"
	StatusSuperseded Status = "superseded"
	StatusArchived   Status = "archived"
)

// Valid reports whether s is a supported record lifecycle state.
func (s Status) Valid() bool {
	switch s {
	case StatusActive, StatusSuperseded, StatusArchived:
		return true
	default:
		return false
	}
}

// Relation classifies directed typed edges between memory records.
type Relation string

const (
	RelSupersedes  Relation = "supersedes"
	RelRelatesTo   Relation = "relates_to"
	RelDependsOn   Relation = "depends_on"
	RelContradicts Relation = "contradicts"
	RelDerivedFrom Relation = "derived_from"
)

// Valid reports whether r is a supported graph edge relation.
func (r Relation) Valid() bool {
	switch r {
	case RelSupersedes, RelRelatesTo, RelDependsOn, RelContradicts, RelDerivedFrom:
		return true
	default:
		return false
	}
}

// DetailLevel controls progressive disclosure verbosity for token efficiency.
type DetailLevel string

const (
	DetailIndex   DetailLevel = "index"
	DetailSummary DetailLevel = "summary"
	DetailFull    DetailLevel = "full"
)

// NormalizeDetailLevel defaults empty values to summary and validates allowed tiers.
func NormalizeDetailLevel(raw string) (DetailLevel, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return DetailSummary, nil
	}
	switch DetailLevel(v) {
	case DetailIndex, DetailSummary, DetailFull:
		return DetailLevel(v), nil
	default:
		return "", errors.New("invalid detail_level (must be index, summary, or full)")
	}
}

// FreshnessLevel summarizes how much anchored files or symbols have drifted since CommitSHA.
type FreshnessLevel string

const (
	FreshnessFresh   FreshnessLevel = "fresh"
	FreshnessAging   FreshnessLevel = "aging"
	FreshnessStale   FreshnessLevel = "stale"
	FreshnessUnknown FreshnessLevel = "unknown"
)

// SymbolAnchor snapshots a concrete code symbol and its signature hash at record/verify time.
type SymbolAnchor struct {
	Path    string `json:"path"`
	Symbol  string `json:"symbol"`
	Kind    string `json:"kind,omitempty"`
	SigHash string `json:"sig_hash,omitempty"`
}

// DriftInfo captures live Git churn plus structural AST/symbol drift since a record's anchor commit.
type DriftInfo struct {
	Level             FreshnessLevel `json:"level"`
	CommitsSince      int            `json:"commits_since"`
	LinesChanged      int            `json:"lines_changed"`
	DeletedPaths      []string       `json:"deleted_paths,omitempty"`
	MissingSymbols    []string       `json:"missing_symbols,omitempty"`
	ChangedSignatures []string       `json:"changed_signatures,omitempty"`
	Note              string         `json:"note,omitempty"`
}

// Edge represents a bi-temporal directed relationship between two memory records.
type Edge struct {
	ID        string    `json:"id"`
	RepoID    string    `json:"repo_id"`
	FromID    string    `json:"from_id"`
	ToID      string    `json:"to_id"`
	Relation  Relation  `json:"relation"`
	Note      string    `json:"note,omitempty"`
	ValidFrom time.Time `json:"valid_from"`
	ValidTo   time.Time `json:"valid_to,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ValidAt reports whether the edge was valid at point-in-time t.
func (e Edge) ValidAt(t time.Time) bool {
	if t.IsZero() {
		return e.ValidTo.IsZero()
	}
	vf := e.ValidFrom
	if vf.IsZero() {
		vf = e.CreatedAt
	}
	if !vf.IsZero() && t.Before(vf) {
		return false
	}
	if !e.ValidTo.IsZero() && !t.Before(e.ValidTo) {
		return false
	}
	return true
}

// Record represents a Git-anchored, bi-temporal engineering fact.
type Record struct {
	ID             string         `json:"id"`
	RepoID         string         `json:"repo_id"`
	Kind           Kind           `json:"kind"`
	Status         Status         `json:"status"`
	Summary        string         `json:"summary"`
	Detail         string         `json:"detail,omitempty"`
	CommitSHA      string         `json:"commit_sha"`
	BranchHint     string         `json:"branch_hint,omitempty"`
	PathGlobs      []string       `json:"path_globs"`
	Symbols        []string       `json:"symbols,omitempty"`
	SymbolAnchors  []SymbolAnchor `json:"symbol_anchors,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	SupersededBy   string         `json:"superseded_by,omitempty"`
	Confidence     float64        `json:"confidence,omitempty"`
	AccessCount    int            `json:"access_count,omitempty"`
	LastRecalledAt time.Time      `json:"last_recalled_at,omitempty"`
	ValidFrom      time.Time      `json:"valid_from,omitempty"`
	ValidTo        time.Time      `json:"valid_to,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// ScoredRecord pairs a matched record with RRF ranking metadata, channel attribution, and live drift.
type ScoredRecord struct {
	Record       Record    `json:"record"`
	Score        float64   `json:"score"`
	MatchedPaths []string  `json:"matched_paths,omitempty"`
	Channels     []string  `json:"channels,omitempty"`
	Drift        DriftInfo `json:"drift"`
	Edges        []Edge    `json:"edges,omitempty"`
}

// ConflictHint alerts callers during Record() when an existing active memory overlaps strongly.
type ConflictHint struct {
	ExistingID   string   `json:"existing_id"`
	Kind         Kind     `json:"kind"`
	Summary      string   `json:"summary"`
	Similarity   float64  `json:"similarity"`
	OverlapPaths []string `json:"overlap_paths,omitempty"`
	Suggestion   string   `json:"suggestion"`
}

// NormalizePath cleans a repository-relative path or glob to slash form without leading "/" or "./".
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for {
		switch {
		case strings.HasPrefix(p, "./"):
			p = strings.TrimPrefix(p, "./")
		case strings.HasPrefix(p, "/"):
			p = strings.TrimPrefix(p, "/")
		default:
			goto trimmed
		}
	}
trimmed:
	if p == "" {
		return ""
	}
	if strings.ContainsAny(p, "*?[{") {
		for strings.Contains(p, "//") {
			p = strings.ReplaceAll(p, "//", "/")
		}
		return strings.TrimSuffix(p, "/")
	}
	cleaned := path.Clean(p)
	if cleaned == "." {
		return "**"
	}
	return cleaned
}

// ValidateRepoPath verifies that raw is a non-empty repository-relative path or glob
// with no leading slash and no parent-directory traversal escaping the repository root.
func ValidateRepoPath(raw string) error {
	trimmed := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if trimmed == "" {
		return errors.New("path must not be empty")
	}
	if strings.HasPrefix(trimmed, "/") {
		return errors.New("path must be repository-relative (no leading slash)")
	}
	norm := NormalizePath(trimmed)
	if norm == "" {
		return errors.New("path must not be empty")
	}
	if strings.HasPrefix(norm, "/") {
		return errors.New("path must be repository-relative (no leading slash)")
	}
	if norm == ".." || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/../") || strings.HasSuffix(norm, "/..") {
		return errors.New("path must not escape repository root")
	}
	return nil
}

// NormalizeList trims, deduplicates, and drops empty strings while preserving order.
func NormalizeList(items []string, normalizePath bool) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if normalizePath {
			v = NormalizePath(v)
		}
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// Validate checks structural invariants required before persistence.
func (r Record) Validate() error {
	if !r.Kind.Valid() {
		return errors.New("invalid memory kind (must be decision, pitfall, invariant, or dead_end)")
	}
	if r.Status != "" && !r.Status.Valid() {
		return errors.New("invalid memory status (must be active, superseded, or archived)")
	}
	if strings.TrimSpace(r.Summary) == "" {
		return errors.New("summary must not be empty")
	}
	if len(r.PathGlobs) == 0 {
		return errors.New("at least one path glob anchor is required")
	}
	for _, p := range r.PathGlobs {
		if err := ValidateRepoPath(p); err != nil {
			return fmt.Errorf("path glob %q: %w", p, err)
		}
	}
	for _, anc := range r.SymbolAnchors {
		if err := ValidateRepoPath(anc.Path); err != nil {
			return fmt.Errorf("symbol anchor path %q: %w", anc.Path, err)
		}
	}
	if math.IsNaN(r.Confidence) || math.IsInf(r.Confidence, 0) || r.Confidence < 0 || r.Confidence > 1 {
		return errors.New("confidence must be within [0, 1]")
	}
	return nil
}

// EffectiveConfidence returns normalized confidence defaulting to 1.0 when unset or non-finite.
func (r Record) EffectiveConfidence() float64 {
	if math.IsNaN(r.Confidence) || math.IsInf(r.Confidence, 0) || r.Confidence <= 0 {
		return 1.0
	}
	if r.Confidence > 1.0 {
		return 1.0
	}
	return r.Confidence
}

// ValidAt reports whether the record was valid at point-in-time t.
func (r Record) ValidAt(t time.Time) bool {
	if t.IsZero() {
		return r.Status == StatusActive && r.ValidTo.IsZero()
	}
	vf := r.ValidFrom
	if vf.IsZero() {
		vf = r.CreatedAt
	}
	if !vf.IsZero() && t.Before(vf) {
		return false
	}
	if !r.ValidTo.IsZero() && !t.Before(r.ValidTo) {
		return false
	}
	return true
}

// EstimateTokens estimates LLM token usage for mixed ASCII and CJK text.
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	asciiChars := 0
	nonASCIIRunes := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		i += size
		if r < 128 {
			asciiChars++
		} else {
			nonASCIIRunes++
		}
	}
	tokens := (asciiChars+3)/4 + (nonASCIIRunes*10+13)/14
	if tokens < 1 {
		return 1
	}
	return tokens
}
