package memory

import (
	"errors"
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

// FreshnessLevel summarizes how much anchored files have drifted since CommitSHA.
type FreshnessLevel string

const (
	FreshnessFresh   FreshnessLevel = "fresh"
	FreshnessAging   FreshnessLevel = "aging"
	FreshnessStale   FreshnessLevel = "stale"
	FreshnessUnknown FreshnessLevel = "unknown"
)

// DriftInfo captures live Git churn since a record's anchor commit.
type DriftInfo struct {
	Level        FreshnessLevel `json:"level"`
	CommitsSince int            `json:"commits_since"`
	LinesChanged int            `json:"lines_changed"`
	DeletedPaths []string       `json:"deleted_paths,omitempty"`
	Note         string         `json:"note,omitempty"`
}

// Record represents a Git-anchored engineering fact.
type Record struct {
	ID           string    `json:"id"`
	RepoID       string    `json:"repo_id"`
	Kind         Kind      `json:"kind"`
	Status       Status    `json:"status"`
	Summary      string    `json:"summary"`
	Detail       string    `json:"detail,omitempty"`
	CommitSHA    string    `json:"commit_sha"`
	BranchHint   string    `json:"branch_hint,omitempty"`
	PathGlobs    []string  `json:"path_globs"`
	Symbols      []string  `json:"symbols,omitempty"`
	Tags         []string  `json:"tags,omitempty"`
	SupersededBy string    `json:"superseded_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ScoredRecord pairs a matched record with ranking metadata and live Git drift.
type ScoredRecord struct {
	Record       Record    `json:"record"`
	Score        float64   `json:"score"`
	MatchedPaths []string  `json:"matched_paths,omitempty"`
	Drift        DriftInfo `json:"drift"`
}

// NormalizePath cleans a repository-relative path or glob to slash form without leading "./".
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ""
	}
	if strings.ContainsAny(p, "*?[") {
		// Preserve glob metacharacters while collapsing redundant slashes.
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
		norm := NormalizePath(p)
		if norm == "" {
			return errors.New("path glob must not be empty")
		}
		if norm == ".." || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/../") {
			return errors.New("path glob must not escape repository root")
		}
	}
	return nil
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
	// Approximate 4 ASCII chars/token and ~1.4 CJK/non-ASCII runes/token.
	tokens := (asciiChars+3)/4 + (nonASCIIRunes*10+13)/14
	if tokens < 1 {
		return 1
	}
	return tokens
}
