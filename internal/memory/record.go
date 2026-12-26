package memory

import (
	"errors"
	"strings"
	"time"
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

// Record represents a Git-anchored engineering fact.
type Record struct {
	ID         string    `json:"id"`
	Kind       Kind      `json:"kind"`
	Summary    string    `json:"summary"`
	Detail     string    `json:"detail,omitempty"`
	CommitSHA  string    `json:"commit_sha"`
	BranchHint string    `json:"branch_hint,omitempty"`
	PathGlobs  []string  `json:"path_globs"`
	CreatedAt  time.Time `json:"created_at"`
}

// Validate checks structural invariants required before persistence.
func (r Record) Validate() error {
	if !r.Kind.Valid() {
		return errors.New("invalid memory kind")
	}
	if strings.TrimSpace(r.Summary) == "" {
		return errors.New("summary must not be empty")
	}
	if len(r.PathGlobs) == 0 {
		return errors.New("at least one path glob anchor is required")
	}
	for _, p := range r.PathGlobs {
		if strings.TrimSpace(p) == "" {
			return errors.New("path glob must not be empty")
		}
	}
	return nil
}
