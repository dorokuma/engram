package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/redact"
	"github.com/dorokuma/engram/internal/store"
	"github.com/dorokuma/engram/internal/symcheck"
)

const (
	DefaultMaxTokens      = 1200
	DefaultPrimeMaxTokens = 450
)

// Service orchestrates Git context discovery, secret redaction, pure-Go AST symbol anchoring,
// dense vector embedding, 4-channel RRF recall, bi-temporal graph edges, progressive disclosure,
// PR diff guard, consolidation, operational doctor, and dual Git sync.
type Service struct {
	repo      gitctx.RepoInfo
	store     *store.Store
	embedder  embed.Embedder
	managedDB bool
	// readOnly marks a handle opened via OpenReadOnly: every path that could write to the
	// store or to <commonDir>/engram (vector backfill, repo_id migration, access telemetry)
	// is skipped instead of attempted.
	readOnly bool
}

func resolveDBPath(info gitctx.RepoInfo, dbOverride string) (dbPath string, isManaged bool) {
	defaultPath := info.StorePath()
	trimmedOverride := strings.TrimSpace(dbOverride)
	if trimmedOverride == "" {
		return defaultPath, true
	}
	if sameFilePath(trimmedOverride, defaultPath) {
		return defaultPath, true
	}
	return trimmedOverride, false
}

func sameFilePath(a, b string) bool {
	ca := canonicalFilePath(a)
	cb := canonicalFilePath(b)
	return ca != "" && ca == cb
}

func canonicalFilePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	dir := filepath.Dir(abs)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(abs))
	}
	return filepath.Clean(abs)
}

// Open initializes a Service bound to the Git repository containing workDir.
// If dbOverride is non-empty, that SQLite path is used instead of <git-common-dir>/engram/engram.db.
func Open(ctx context.Context, workDir, dbOverride string) (*Service, error) {
	info, err := gitctx.Discover(ctx, workDir)
	if err != nil {
		return nil, err
	}
	dbPath, isManaged := resolveDBPath(info, dbOverride)
	st, err := store.OpenWithOptions(dbPath, store.OpenOptions{ManagedDir: isManaged})
	if err != nil {
		return nil, err
	}
	if isManaged && info.HeadSHA != "" {
		_ = gitctx.PersistRepoID(info.CommonDir, info.RepoID)
	}
	if info.HeadSHA != "" && info.FallbackRepoID != "" && info.RepoID != info.FallbackRepoID {
		if _, err := st.MigrateRepoID(ctx, info.FallbackRepoID, info.RepoID); err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("migrate unborn repo_id: %w", err)
		}
	}
	return &Service{
		repo:      info,
		store:     st,
		embedder:  embed.FromEnv(),
		managedDB: isManaged,
	}, nil
}

// OpenReadOnly initializes a read-only Service bound to workDir without mutating file/directory
// permissions, creating directories/databases/WAL sidecars, or running schema/repo migrations.
// Use for diagnostic inspection such as Doctor(ctx, false) and for the MCP --read-only role.
func OpenReadOnly(ctx context.Context, workDir, dbOverride string) (*Service, error) {
	info, err := gitctx.DiscoverReadOnly(ctx, workDir)
	if err != nil {
		return nil, err
	}
	dbPath, isManaged := resolveDBPath(info, dbOverride)
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	svc := &Service{
		repo:      info,
		store:     st,
		embedder:  embed.FromEnv(),
		managedDB: isManaged,
		readOnly:  true,
	}
	svc.adoptUnbornRepoID(ctx)
	return svc, nil
}

// adoptUnbornRepoID keeps pre-commit records visible to a read-only handle after the repository's
// first commit. Records written while the repository was unborn live under FallbackRepoID (seeded
// from the Git common dir); the first commit switches RepoID to a root-commit seed, and a writable
// Open migrates FallbackRepoID -> RepoID. A read-only handle must not migrate rows or persist
// repo_id, so when the new RepoID holds zero records and FallbackRepoID still holds pre-commit
// records it binds s.repo.RepoID to FallbackRepoID in memory only.
func (s *Service) adoptUnbornRepoID(ctx context.Context) {
	info := s.repo
	if info.HeadSHA == "" || info.FallbackRepoID == "" || info.RepoID == info.FallbackRepoID {
		return
	}
	migrated, err := s.store.List(ctx, info.RepoID, store.ListFilter{Limit: 1})
	if err != nil || len(migrated) > 0 {
		return
	}
	unborn, err := s.store.List(ctx, info.FallbackRepoID, store.ListFilter{Limit: 1})
	if err != nil || len(unborn) == 0 {
		return
	}
	s.repo.RepoID = info.FallbackRepoID
}

// Close releases the underlying SQLite handle.
func (s *Service) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// RefreshGit updates live HEAD SHA and branch metadata without reopening SQLite.
func (s *Service) RefreshGit(ctx context.Context) {
	if s == nil || s.repo.WorktreeRoot == "" {
		return
	}
	if s.readOnly {
		// A read-only handle must not migrate records or persist repo_id; it only refreshes the
		// live HEAD/branch view, keeping the RepoID the store was opened with.
		info, err := gitctx.DiscoverReadOnly(ctx, s.repo.WorktreeRoot)
		if err != nil {
			return
		}
		s.repo.HeadSHA = info.HeadSHA
		s.repo.Branch = info.Branch
		return
	}
	info, err := gitctx.Discover(ctx, s.repo.WorktreeRoot)
	if err != nil {
		return
	}
	if info.HeadSHA != "" && s.repo.HeadSHA == "" && info.RepoID != "" && info.RepoID != s.repo.RepoID {
		if s.store != nil {
			if _, err := s.store.MigrateRepoID(ctx, s.repo.RepoID, info.RepoID); err == nil {
				s.repo.RepoID = info.RepoID
				if s.managedDB {
					_ = gitctx.PersistRepoID(info.CommonDir, info.RepoID)
				}
			}
		}
	} else if s.managedDB && info.HeadSHA != "" && s.repo.HeadSHA == "" && info.RepoID != "" {
		_ = gitctx.PersistRepoID(info.CommonDir, info.RepoID)
	}
	s.repo.HeadSHA = info.HeadSHA
	s.repo.Branch = info.Branch
}

// Repo returns discovered Git metadata for the active repository.
func (s *Service) Repo() gitctx.RepoInfo {
	return s.repo
}

// DBPath returns the active SQLite database file path.
func (s *Service) DBPath() string {
	return s.store.Path()
}

// EmbedderName returns the active semantic embedding model identifier.
func (s *Service) EmbedderName() string {
	if s == nil || s.embedder == nil {
		return ""
	}
	return s.embedder.Name()
}

// InitResult summarizes repository initialization state.
type InitResult struct {
	Repo          gitctx.RepoInfo `json:"repo"`
	DBPath        string          `json:"db_path"`
	Embedder      string          `json:"embedder"`
	ActiveRecords int             `json:"active_records"`
}

// Init verifies store accessibility, backfills any missing vectors, and reports status.
func (s *Service) Init(ctx context.Context) (InitResult, error) {
	if _, _, err := s.backfillMissingVectors(ctx); err != nil {
		return InitResult{}, err
	}
	active, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return InitResult{}, err
	}
	return InitResult{
		Repo:          s.repo,
		DBPath:        s.store.Path(),
		Embedder:      s.EmbedderName(),
		ActiveRecords: len(active),
	}, nil
}

// RecordInput defines parameters for storing a new Git-anchored memory.
type RecordInput struct {
	Kind         memory.Kind `json:"kind"`
	Summary      string      `json:"summary"`
	Detail       string      `json:"detail,omitempty"`
	PathGlobs    []string    `json:"paths,omitempty"`
	Symbols      []string    `json:"symbols,omitempty"`
	Tags         []string    `json:"tags,omitempty"`
	CommitSHA    string      `json:"commit_sha,omitempty"`
	BranchHint   string      `json:"branch_hint,omitempty"`
	SupersedesID string      `json:"supersedes_id,omitempty"`
	Confidence   float64     `json:"confidence,omitempty"`
	AllowRedact  bool        `json:"allow_redact,omitempty"`
	Force        bool        `json:"force,omitempty"`
}

// RecordResult returns the persisted record, redaction findings, and potential conflict hints.
type RecordResult struct {
	Record             memory.Record         `json:"record"`
	RedactedFindings   []redact.Finding      `json:"redacted_findings,omitempty"`
	PotentialConflicts []memory.ConflictHint `json:"potential_conflicts,omitempty"`
	InferredPaths      bool                  `json:"inferred_paths,omitempty"`
}

// Record validates, runs the secret firewall across all fields, captures AST symbol anchors,
// checks duplicates & overlaps, embeds into SQLite vectors, and persists atomically.
func (s *Service) Record(ctx context.Context, in RecordInput) (RecordResult, error) {
	s.RefreshGit(ctx)

	if math.IsNaN(in.Confidence) || math.IsInf(in.Confidence, 0) || in.Confidence < 0 || in.Confidence > 1 {
		return RecordResult{}, errors.New("confidence must be within [0, 1]")
	}
	if !in.Kind.Valid() {
		return RecordResult{}, errors.New("invalid memory kind (must be decision, pitfall, invariant, or dead_end)")
	}

	// Validate raw path globs before normalization (which strips leading slashes) or AST file reads.
	for _, raw := range in.PathGlobs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if err := memory.ValidateRepoPath(raw); err != nil {
			return RecordResult{}, fmt.Errorf("path glob %q: %w", raw, err)
		}
	}

	paths := memory.NormalizeList(in.PathGlobs, true)
	inferred := false
	if len(paths) == 0 {
		changed, _ := gitctx.ChangedFiles(ctx, s.repo.WorktreeRoot)
		if len(changed) > 0 {
			paths = changed
			inferred = true
		}
	}
	if len(paths) == 0 {
		return RecordResult{}, errors.New("at least one path anchor is required (pass --paths or have modified files in git)")
	}
	for _, p := range paths {
		if err := memory.ValidateRepoPath(p); err != nil {
			return RecordResult{}, fmt.Errorf("path glob %q: %w", p, err)
		}
	}

	commitSHA := strings.TrimSpace(in.CommitSHA)
	if commitSHA == "" {
		commitSHA = s.repo.HeadSHA
	}
	branch := strings.TrimSpace(in.BranchHint)
	if branch == "" {
		branch = s.repo.Branch
	}

	rec := memory.Record{
		RepoID:     s.repo.RepoID,
		Kind:       in.Kind,
		Status:     memory.StatusActive,
		Summary:    strings.TrimSpace(in.Summary),
		Detail:     strings.TrimSpace(in.Detail),
		CommitSHA:  commitSHA,
		BranchHint: branch,
		PathGlobs:  paths,
		Symbols:    memory.NormalizeList(in.Symbols, false),
		Tags:       memory.NormalizeList(in.Tags, false),
		Confidence: in.Confidence,
	}

	findings, err := checkRecordSecrets(&rec, in.AllowRedact)
	if err != nil {
		return RecordResult{}, err
	}
	rec.PathGlobs = memory.NormalizeList(rec.PathGlobs, true)
	rec.Symbols = memory.NormalizeList(rec.Symbols, false)
	rec.Tags = memory.NormalizeList(rec.Tags, false)

	// Pre-validate full record structure BEFORE CaptureAnchors and persistence.
	if err := rec.Validate(); err != nil {
		return RecordResult{}, err
	}

	supersedesID := strings.TrimSpace(in.SupersedesID)
	if supersedesID != "" {
		if _, err := s.store.Get(ctx, s.repo.RepoID, supersedesID); err != nil {
			return RecordResult{}, fmt.Errorf("supersedes_id %s: %w", supersedesID, err)
		}
	}

	existingActive, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{
		Status: memory.StatusActive,
	})
	if err != nil {
		return RecordResult{}, err
	}
	if !in.Force {
		for _, ex := range existingActive {
			if supersedesID != "" && ex.ID == supersedesID {
				continue
			}
			if ex.Kind == rec.Kind && strings.EqualFold(strings.TrimSpace(ex.Summary), rec.Summary) && sameStrings(ex.PathGlobs, rec.PathGlobs) {
				return RecordResult{}, fmt.Errorf("duplicate active %s record already exists (%s); pass force=true to override", rec.Kind, ex.ID)
			}
		}
	}

	rec.SymbolAnchors = symcheck.CaptureAnchors(s.repo.WorktreeRoot, rec.PathGlobs, rec.Symbols)

	saved, err := s.store.InsertAndSupersede(ctx, rec, supersedesID)
	if err != nil {
		return RecordResult{}, err
	}

	// Compute and persist vector embedding using actual model attribution.
	newVec, vecModel := s.indexRecordVector(ctx, saved)

	// Non-blocking conflict/overlap detection against other active records.
	conflicts := s.detectConflicts(ctx, saved, newVec, vecModel, existingActive, supersedesID)

	return RecordResult{
		Record:             saved,
		RedactedFindings:   findings,
		PotentialConflicts: conflicts,
		InferredPaths:      inferred,
	}, nil
}

// RecallInput configures 4-channel RRF, bi-temporal, progressive-disclosure retrieval.
type RecallInput struct {
	Paths                []string           `json:"paths,omitempty"`
	Symbols              []string           `json:"symbols,omitempty"`
	Query                string             `json:"query,omitempty"`
	Kind                 memory.Kind        `json:"kind,omitempty"`
	DetailLevel          memory.DetailLevel `json:"detail_level,omitempty"`
	AsOf                 time.Time          `json:"as_of,omitempty"`
	MaxTokens            int                `json:"max_tokens,omitempty"`
	Limit                int                `json:"limit,omitempty"`
	IncludeInactive      bool               `json:"include_inactive,omitempty"`
	NoGraph              bool               `json:"no_graph,omitempty"`
	DisablePathInference bool               `json:"disable_path_inference,omitempty"`
}

// RecallOutput returns token-budgeted, drift-annotated memories at the chosen progressive disclosure tier.
type RecallOutput struct {
	RepoID          string                `json:"repo_id"`
	Branch          string                `json:"branch"`
	HeadSHA         string                `json:"head_sha"`
	DetailLevel     memory.DetailLevel    `json:"detail_level"`
	AsOf            time.Time             `json:"as_of,omitempty"`
	TargetPaths     []string              `json:"target_paths,omitempty"`
	TargetSymbols   []string              `json:"target_symbols,omitempty"`
	InferredPaths   bool                  `json:"inferred_paths,omitempty"`
	Records         []memory.ScoredRecord `json:"records"`
	UsedTokens      int                   `json:"used_tokens"`
	MaxTokens       int                   `json:"max_tokens"`
	TotalMatched    int                   `json:"total_matched"`
	OmittedCount    int                   `json:"omitted_count"`
	OmittedByLimit  int                   `json:"omitted_by_limit,omitempty"`
	OmittedByBudget int                   `json:"omitted_by_budget,omitempty"`
}

func (s *Service) recallRanked(ctx context.Context, in RecallInput) ([]memory.ScoredRecord, []string, []string, bool, error) {
	s.RefreshGit(ctx)
	if _, _, err := s.backfillMissingVectors(ctx); err != nil {
		return nil, nil, nil, false, err
	}

	targetPaths := memory.NormalizeList(in.Paths, true)
	targetSymbols := memory.NormalizeList(in.Symbols, false)
	inferred := false
	if !in.DisablePathInference && len(targetPaths) == 0 && len(targetSymbols) == 0 && strings.TrimSpace(in.Query) == "" && in.AsOf.IsZero() {
		changed, _ := gitctx.ChangedFiles(ctx, s.repo.WorktreeRoot)
		if len(changed) == 0 {
			changed = gitctx.RecentCommitFiles(ctx, s.repo.WorktreeRoot, 1)
		}
		if len(changed) > 0 {
			targetPaths = changed
			inferred = true
		}
	}

	var queryVec []float32
	vectorModel := s.EmbedderName()
	if s.embedder != nil && strings.TrimSpace(in.Query) != "" {
		if v, m, err := embed.EmbedWithModel(ctx, s.embedder, in.Query); err == nil && len(v) > 0 && m != "" {
			queryVec = v
			vectorModel = m
		}
	}

	rawHits, err := s.store.Search(ctx, s.repo.RepoID, store.SearchOptions{
		Paths:           targetPaths,
		Symbols:         targetSymbols,
		Query:           in.Query,
		QueryVector:     queryVec,
		VectorModel:     vectorModel,
		Branch:          s.repo.Branch,
		Kind:            in.Kind,
		AsOf:            in.AsOf,
		IncludeInactive: in.IncludeInactive,
		IncludeGraph:    !in.NoGraph,
	})
	if err != nil {
		return nil, nil, nil, false, err
	}

	driftCache := make(map[string]memory.DriftInfo)
	for i := range rawHits {
		rec := rawHits[i].Record
		drift := s.computeFullDrift(ctx, rec, driftCache)
		rawHits[i].Drift = drift
		switch drift.Level {
		case memory.FreshnessStale:
			rawHits[i].Score -= 1.5
		case memory.FreshnessAging:
			rawHits[i].Score -= 0.3
		}
		if rec.Kind == memory.KindDeadEnd && gitctx.BranchMerged(ctx, s.repo.WorktreeRoot, rec.BranchHint, s.repo.Branch, rec.CommitSHA) {
			rawHits[i].Score -= 2.0
			if rawHits[i].Drift.Note == "" {
				rawHits[i].Drift.Note = fmt.Sprintf("branch %q already merged into HEAD", rec.BranchHint)
			}
		}
		rawHits[i].Score = math.Round(rawHits[i].Score*1000) / 1000
	}

	sort.Slice(rawHits, func(i, j int) bool {
		if rawHits[i].Score != rawHits[j].Score {
			return rawHits[i].Score > rawHits[j].Score
		}
		if !rawHits[i].Record.CreatedAt.Equal(rawHits[j].Record.CreatedAt) {
			return rawHits[i].Record.CreatedAt.After(rawHits[j].Record.CreatedAt)
		}
		return rawHits[i].Record.ID > rawHits[j].Record.ID
	})

	return rawHits, targetPaths, targetSymbols, inferred, nil
}

// Recall fetches 4-channel RRF ranked memories, evaluates live Git + AST symbol drift,
// reinforces access counts, and packs results strictly within MaxTokens.
func (s *Service) Recall(ctx context.Context, in RecallInput) (RecallOutput, error) {
	maxTokens := in.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	detailLevel := in.DetailLevel
	if detailLevel == "" {
		detailLevel = memory.DetailSummary
	}

	rawHits, targetPaths, targetSymbols, inferred, err := s.recallRanked(ctx, in)
	if err != nil {
		return RecallOutput{}, err
	}

	totalMatched := len(rawHits)
	packed := make([]memory.ScoredRecord, 0, len(rawHits))

	// Reserve actual Markdown header + point-in-time + scope framing tokens before packing cards.
	headerDraft := recallHeaderText(RecallOutput{
		DetailLevel:   detailLevel,
		AsOf:          in.AsOf,
		TargetPaths:   targetPaths,
		InferredPaths: inferred,
		Records:       rawHits,
		UsedTokens:    maxTokens,
		MaxTokens:     maxTokens,
		TotalMatched:  totalMatched,
	})
	usedTokens := memory.EstimateTokens(headerDraft)
	omittedByLimit := 0
	omittedByBudget := 0

	var recalledIDs []string
	for idx, item := range rawHits {
		if in.Limit > 0 && len(packed) >= in.Limit {
			omittedByLimit = totalMatched - len(packed)
			break
		}
		if detailLevel == memory.DetailFull {
			edges, err := s.store.EdgesFor(ctx, s.repo.RepoID, item.Record.ID, false)
			if err != nil {
				return RecallOutput{}, err
			}
			item.Edges = edges
		}
		cardTokens := memory.EstimateTokens(FormatRecordCardAt(item, detailLevel))
		footerReserve := 0
		remainingAfter := totalMatched - (idx + 1)
		if remainingAfter > 0 {
			byLimit := in.Limit > 0 && len(packed)+1 >= in.Limit
			footerReserve = recallFooterTokens(remainingAfter, byLimit)
		}
		if len(packed) > 0 && usedTokens+cardTokens+footerReserve > maxTokens {
			omittedByBudget = totalMatched - len(packed)
			break
		}
		packed = append(packed, item)
		usedTokens += cardTokens
		recalledIDs = append(recalledIDs, item.Record.ID)
	}

	if in.AsOf.IsZero() && len(recalledIDs) > 0 {
		_ = s.store.RecordAccess(ctx, s.repo.RepoID, recalledIDs)
	}

	out := RecallOutput{
		RepoID:          s.repo.RepoID,
		Branch:          s.repo.Branch,
		HeadSHA:         s.repo.HeadSHA,
		DetailLevel:     detailLevel,
		AsOf:            in.AsOf,
		TargetPaths:     targetPaths,
		TargetSymbols:   targetSymbols,
		InferredPaths:   inferred,
		Records:         packed,
		UsedTokens:      usedTokens,
		MaxTokens:       maxTokens,
		TotalMatched:    totalMatched,
		OmittedCount:    totalMatched - len(packed),
		OmittedByLimit:  omittedByLimit,
		OmittedByBudget: omittedByBudget,
	}
	out.UsedTokens = memory.EstimateTokens(FormatRecallMarkdown(out))
	return out, nil
}

// PrimeOutput holds a low-token SessionStart / PreCompact briefing.
type PrimeOutput struct {
	Repo          gitctx.RepoInfo       `json:"repo"`
	ActiveCount   int                   `json:"active_count"`
	StaleCount    int                   `json:"stale_count"`
	DirtyFiles    []string              `json:"dirty_files,omitempty"`
	Highlights    []memory.ScoredRecord `json:"highlights"`
	UsedTokens    int                   `json:"used_tokens"`
	MaxTokens     int                   `json:"max_tokens"`
	OmittedCount  int                   `json:"omitted_count"`
	WorkflowHints []string              `json:"workflow_hints"`
}

// Prime generates a fast, ultra-compact progressive-disclosure index briefing for agent SessionStart hooks.
func (s *Service) Prime(ctx context.Context, maxTokens int) (PrimeOutput, error) {
	s.RefreshGit(ctx)
	if maxTokens <= 0 {
		maxTokens = DefaultPrimeMaxTokens
	}
	dirty, _ := gitctx.ChangedFiles(ctx, s.repo.WorktreeRoot)
	scopePaths := dirty
	if len(scopePaths) == 0 {
		scopePaths = gitctx.RecentCommitFiles(ctx, s.repo.WorktreeRoot, 2)
	}

	allActive, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return PrimeOutput{}, err
	}

	driftCache := make(map[string]memory.DriftInfo)
	staleCount := 0
	for _, rec := range allActive {
		if s.computeFullDrift(ctx, rec, driftCache).Level == memory.FreshnessStale {
			staleCount++
		}
	}

	var candidates []memory.ScoredRecord
	limitCap := 12
	if len(scopePaths) > 0 {
		ranked, _, _, _, err := s.recallRanked(ctx, RecallInput{
			Paths:                scopePaths,
			DetailLevel:          memory.DetailIndex,
			DisablePathInference: true,
		})
		if err != nil {
			return PrimeOutput{}, err
		}
		candidates = ranked
	}
	// If path-scoped recall found nothing, surface top active invariants/pitfalls repo-wide.
	if len(candidates) == 0 && len(allActive) > 0 {
		limitCap = 8
		ranked, _, _, _, err := s.recallRanked(ctx, RecallInput{
			DetailLevel:          memory.DetailIndex,
			DisablePathInference: true,
		})
		if err != nil {
			return PrimeOutput{}, err
		}
		candidates = ranked
	}

	hints := []string{
		"Expand shortlisted IDs: engram(action=\"batch_get\", ids=[...]) or `engram show <id>`",
		"Before committing/PR: engram(action=\"check_diff\") or `engram check-diff --staged`",
	}

	out := PrimeOutput{
		Repo:          s.repo,
		ActiveCount:   len(allActive),
		StaleCount:    staleCount,
		DirtyFiles:    dirty,
		Highlights:    make([]memory.ScoredRecord, 0),
		MaxTokens:     maxTokens,
		WorkflowHints: hints,
	}

	// Reserve actual header + working-files + hints tokens without any artificial floor above maxTokens.
	baseFramingTokens := primeFramingTokens(out)
	usedTokens := baseFramingTokens
	var highlightedIDs []string
	for idx, cand := range candidates {
		if len(out.Highlights) >= limitCap {
			break
		}
		cardTokens := memory.EstimateTokens(FormatRecordCardAt(cand, memory.DetailIndex))
		remAfter := len(candidates) - (idx + 1)
		omittedTokens := 0
		if remAfter > 0 {
			omittedTokens = memory.EstimateTokens(fmt.Sprintf("... +%d more matching memories.\n", remAfter))
		}
		if usedTokens+cardTokens+omittedTokens > maxTokens {
			break
		}
		out.Highlights = append(out.Highlights, cand)
		usedTokens += cardTokens
		highlightedIDs = append(highlightedIDs, cand.Record.ID)
	}
	out.OmittedCount = len(candidates) - len(out.Highlights)
	if len(highlightedIDs) > 0 {
		_ = s.store.RecordAccess(ctx, s.repo.RepoID, highlightedIDs)
	}
	out.UsedTokens = memory.EstimateTokens(FormatPrimeMarkdown(out))
	return out, nil
}

// TimelineInput configures chronological neighborhood expansion around an anchor ID or time window.
type TimelineInput struct {
	AnchorID  string      `json:"anchor_id,omitempty"`
	Before    int         `json:"before,omitempty"`
	BeforeSet bool        `json:"before_set,omitempty"`
	After     int         `json:"after,omitempty"`
	AfterSet  bool        `json:"after_set,omitempty"`
	Branch    string      `json:"branch,omitempty"`
	Kind      memory.Kind `json:"kind,omitempty"`
	Since     time.Time   `json:"since,omitempty"`
	Until     time.Time   `json:"until,omitempty"`
	Limit     int         `json:"limit,omitempty"`
}

// Timeline returns chronological context around an anchor ID or time window with live drift status.
func (s *Service) Timeline(ctx context.Context, in TimelineInput) ([]memory.ScoredRecord, error) {
	s.RefreshGit(ctx)
	recs, err := s.store.Timeline(ctx, s.repo.RepoID, store.TimelineOptions{
		AnchorID:  strings.TrimSpace(in.AnchorID),
		Before:    in.Before,
		BeforeSet: in.BeforeSet,
		After:     in.After,
		AfterSet:  in.AfterSet,
		Branch:    strings.TrimSpace(in.Branch),
		Kind:      in.Kind,
		Since:     in.Since,
		Until:     in.Until,
		Limit:     in.Limit,
	})
	if err != nil {
		return nil, err
	}
	cache := make(map[string]memory.DriftInfo)
	out := make([]memory.ScoredRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, memory.ScoredRecord{
			Record: r,
			Drift:  s.computeFullDrift(ctx, r, cache),
		})
	}
	return out, nil
}

// BatchGet hydrates full records, live drift, and active graph edges for shortlisted IDs in one batch.
func (s *Service) BatchGet(ctx context.Context, ids []string) ([]memory.ScoredRecord, error) {
	s.RefreshGit(ctx)
	recs, err := s.store.BatchGet(ctx, s.repo.RepoID, ids)
	if err != nil {
		return nil, err
	}
	cache := make(map[string]memory.DriftInfo)
	out := make([]memory.ScoredRecord, 0, len(recs))
	foundIDs := make([]string, 0, len(recs))
	for _, r := range recs {
		edges, err := s.store.EdgesFor(ctx, s.repo.RepoID, r.ID, false)
		if err != nil {
			return nil, err
		}
		out = append(out, memory.ScoredRecord{
			Record: r,
			Drift:  s.computeFullDrift(ctx, r, cache),
			Edges:  edges,
		})
		foundIDs = append(foundIDs, r.ID)
	}
	if len(foundIDs) > 0 {
		_ = s.store.RecordAccess(ctx, s.repo.RepoID, foundIDs)
	}
	return out, nil
}

// Link creates a typed directed edge between two records in this repository.
func (s *Service) Link(ctx context.Context, fromID string, rel memory.Relation, toID, note string) (memory.Edge, error) {
	noteRes, err := redact.Check(strings.TrimSpace(note), false)
	if err != nil {
		return memory.Edge{}, fmt.Errorf("edge note: %w", err)
	}
	return s.store.AddEdge(ctx, memory.Edge{
		RepoID:   s.repo.RepoID,
		FromID:   strings.TrimSpace(fromID),
		ToID:     strings.TrimSpace(toID),
		Relation: rel,
		Note:     noteRes.Text,
	})
}

// GraphOutput holds connected nodes and edges around a root record.
type GraphOutput struct {
	RootID string          `json:"root_id"`
	Depth  int             `json:"depth"`
	Nodes  []memory.Record `json:"nodes"`
	Edges  []memory.Edge   `json:"edges"`
}

// Graph inspects the bi-temporal relationship neighborhood around rootID.
func (s *Service) Graph(ctx context.Context, rootID string, depth int) (GraphOutput, error) {
	if depth < 0 || depth > 3 {
		return GraphOutput{}, errors.New("graph depth must be between 1 and 3")
	}
	if depth == 0 {
		depth = 2
	}
	nodes, edges, err := s.store.GraphNeighborhood(ctx, s.repo.RepoID, strings.TrimSpace(rootID), depth)
	if err != nil {
		return GraphOutput{}, err
	}
	if nodes == nil {
		nodes = []memory.Record{}
	}
	if edges == nil {
		edges = []memory.Edge{}
	}
	return GraphOutput{
		RootID: strings.TrimSpace(rootID),
		Depth:  depth,
		Nodes:  nodes,
		Edges:  edges,
	}, nil
}

// CheckDiffInput configures PR / pre-commit architectural invariant checking.
type CheckDiffInput struct {
	Staged    bool   `json:"staged,omitempty"`
	BaseRef   string `json:"base_ref,omitempty"`
	MaxTokens int    `json:"max_tokens,omitempty"`
}

// CheckDiffReport surfaces all active architectural invariants, pitfalls, and decisions governing a diff.
type CheckDiffReport struct {
	RepoID         string                `json:"repo_id"`
	Branch         string                `json:"branch"`
	ChangedFiles   []string              `json:"changed_files"`
	ChangedSymbols []string              `json:"changed_symbols,omitempty"`
	Invariants     []memory.ScoredRecord `json:"invariants,omitempty"`
	Pitfalls       []memory.ScoredRecord `json:"pitfalls,omitempty"`
	Decisions      []memory.ScoredRecord `json:"decisions,omitempty"`
	DeadEnds       []memory.ScoredRecord `json:"dead_ends,omitempty"`
	TotalMatched   int                   `json:"total_matched"`
	OmittedCount   int                   `json:"omitted_count,omitempty"`
}

// CheckDiff inspects staged, working-tree, or base..HEAD changes and surfaces governing codebase memories.
// Active invariants and pitfalls are always preserved and never crowded out by lower-priority decisions.
func (s *Service) CheckDiff(ctx context.Context, in CheckDiffInput) (CheckDiffReport, error) {
	baseRef := strings.TrimSpace(in.BaseRef)
	if in.Staged && baseRef != "" {
		return CheckDiffReport{}, errors.New("staged and base_ref are mutually exclusive")
	}
	s.RefreshGit(ctx)
	files, err := gitctx.DiffFiles(ctx, s.repo.WorktreeRoot, in.Staged, baseRef)
	if err != nil {
		return CheckDiffReport{}, err
	}
	if files == nil {
		files = []string{}
	}
	syms := gitctx.DiffChangedSymbols(ctx, s.repo.WorktreeRoot, in.Staged, baseRef)
	rep := CheckDiffReport{
		RepoID:         s.repo.RepoID,
		Branch:         s.repo.Branch,
		ChangedFiles:   files,
		ChangedSymbols: syms,
	}
	if len(files) == 0 && len(syms) == 0 {
		return rep, nil
	}
	maxTokens := in.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 2400
	}

	matched, _, _, _, err := s.recallRanked(ctx, RecallInput{
		Paths:                files,
		Symbols:              syms,
		DetailLevel:          memory.DetailSummary,
		DisablePathInference: true,
	})
	if err != nil {
		return CheckDiffReport{}, err
	}

	rep.TotalMatched = len(matched)
	var decisions []memory.ScoredRecord
	var deadEnds []memory.ScoredRecord
	usedTokens := memory.EstimateTokens(checkDiffHeaderText(rep))
	var shownIDs []string

	// Pass 1: Always retain ALL governing Invariants and Pitfalls without silent loss.
	for _, sr := range matched {
		switch sr.Record.Kind {
		case memory.KindInvariant:
			rep.Invariants = append(rep.Invariants, sr)
			usedTokens += memory.EstimateTokens(FormatRecordCardAt(sr, memory.DetailSummary))
			shownIDs = append(shownIDs, sr.Record.ID)
		case memory.KindPitfall:
			rep.Pitfalls = append(rep.Pitfalls, sr)
			usedTokens += memory.EstimateTokens(FormatRecordCardAt(sr, memory.DetailSummary))
			shownIDs = append(shownIDs, sr.Record.ID)
		case memory.KindDecision:
			decisions = append(decisions, sr)
		case memory.KindDeadEnd:
			deadEnds = append(deadEnds, sr)
		}
	}

	// Pass 2: Pack lower-priority Decisions and DeadEnds within remaining token budget.
	packWithinBudget := func(items []memory.ScoredRecord, dst *[]memory.ScoredRecord) {
		for _, sr := range items {
			cardTokens := memory.EstimateTokens(FormatRecordCardAt(sr, memory.DetailSummary))
			if usedTokens+cardTokens > maxTokens {
				break
			}
			*dst = append(*dst, sr)
			usedTokens += cardTokens
			shownIDs = append(shownIDs, sr.Record.ID)
		}
	}
	packWithinBudget(decisions, &rep.Decisions)
	packWithinBudget(deadEnds, &rep.DeadEnds)

	shownCount := len(rep.Invariants) + len(rep.Pitfalls) + len(rep.Decisions) + len(rep.DeadEnds)
	rep.OmittedCount = rep.TotalMatched - shownCount
	if len(shownIDs) > 0 {
		_ = s.store.RecordAccess(ctx, s.repo.RepoID, shownIDs)
	}
	return rep, nil
}

// AuditItem captures freshness, AST symbol drift, and branch-merge health of an active record.
type AuditItem struct {
	Record       memory.Record    `json:"record"`
	Drift        memory.DriftInfo `json:"drift"`
	BranchMerged bool             `json:"branch_merged,omitempty"`
}

// AuditReport summarizes staleness across all active records in the repository.
type AuditReport struct {
	RepoID         string      `json:"repo_id"`
	HeadSHA        string      `json:"head_sha"`
	TotalActive    int         `json:"total_active"`
	FreshCount     int         `json:"fresh_count"`
	AgingCount     int         `json:"aging_count"`
	StaleCount     int         `json:"stale_count"`
	UnknownCount   int         `json:"unknown_count"`
	SymbolDrifts   int         `json:"symbol_drifts"`
	MergedDeadEnds int         `json:"merged_dead_ends"`
	AutoArchived   []string    `json:"auto_archived,omitempty"`
	Items          []AuditItem `json:"items"`
}

// Audit inspects every active memory against current Git HEAD and AST symbol anchors.
func (s *Service) Audit(ctx context.Context, archiveMergedDeadEnds bool) (AuditReport, error) {
	s.RefreshGit(ctx)
	active, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return AuditReport{}, err
	}
	rep := AuditReport{
		RepoID:      s.repo.RepoID,
		HeadSHA:     s.repo.HeadSHA,
		TotalActive: len(active),
		Items:       make([]AuditItem, 0, len(active)),
	}
	cache := make(map[string]memory.DriftInfo)
	for _, rec := range active {
		drift := s.computeFullDrift(ctx, rec, cache)
		merged := rec.Kind == memory.KindDeadEnd && gitctx.BranchMerged(ctx, s.repo.WorktreeRoot, rec.BranchHint, s.repo.Branch, rec.CommitSHA)
		if len(drift.MissingSymbols) > 0 || len(drift.ChangedSignatures) > 0 {
			rep.SymbolDrifts++
		}
		if merged {
			rep.MergedDeadEnds++
			if archiveMergedDeadEnds {
				if err := s.store.Archive(ctx, s.repo.RepoID, rec.ID); err != nil {
					return AuditReport{}, fmt.Errorf("archive merged dead_end %s: %w", rec.ID, err)
				}
				rep.AutoArchived = append(rep.AutoArchived, rec.ID)
				continue
			}
		}
		switch drift.Level {
		case memory.FreshnessFresh:
			rep.FreshCount++
		case memory.FreshnessAging:
			rep.AgingCount++
		case memory.FreshnessStale:
			rep.StaleCount++
		default:
			rep.UnknownCount++
		}
		rep.Items = append(rep.Items, AuditItem{
			Record:       rec,
			Drift:        drift,
			BranchMerged: merged,
		})
	}
	return rep, nil
}

// DuplicatePair describes two active records with high semantic + path overlap.
type DuplicatePair struct {
	OlderID    string  `json:"older_id"`
	NewerID    string  `json:"newer_id"`
	Similarity float64 `json:"similarity"`
	OlderText  string  `json:"older_text"`
	NewerText  string  `json:"newer_text"`
}

// ConsolidateReport summarizes hygiene candidates and any actions applied.
type ConsolidateReport struct {
	Applied          bool            `json:"applied"`
	MergedDeadEnds   []string        `json:"merged_dead_ends,omitempty"`
	DuplicatePairs   []DuplicatePair `json:"duplicate_pairs,omitempty"`
	MissingSymbolIDs []string        `json:"missing_symbol_ids,omitempty"`
	ArchivedCount    int             `json:"archived_count"`
	SupersededCount  int             `json:"superseded_count"`
}

// Consolidate detects merged dead_ends, near-duplicate active records, and missing-symbol records.
// When apply=true, safely archives merged dead_ends and supersedes strictly guarded older near-duplicates.
func (s *Service) Consolidate(ctx context.Context, apply bool) (ConsolidateReport, error) {
	s.RefreshGit(ctx)
	_, usedModel, err := s.backfillMissingVectors(ctx)
	if err != nil {
		return ConsolidateReport{}, err
	}

	active, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return ConsolidateReport{}, err
	}

	vecModel := usedModel
	if vecModel == "" {
		vecModel = s.EmbedderName()
	}
	vecMap, err := s.store.ListVectors(ctx, s.repo.RepoID, vecModel)
	if err != nil {
		return ConsolidateReport{}, err
	}
	if len(vecMap) == 0 {
		if fb, ok := s.embedder.(*embed.FallbackEmbedder); ok && fb.Fallback != nil && fb.Fallback.Name() != vecModel {
			vecMap, err = s.store.ListVectors(ctx, s.repo.RepoID, fb.Fallback.Name())
			if err != nil {
				return ConsolidateReport{}, err
			}
		}
	}

	rep := ConsolidateReport{Applied: apply}
	cache := make(map[string]memory.DriftInfo)
	archivedSet := make(map[string]bool)

	for _, r := range active {
		if r.Kind == memory.KindDeadEnd && gitctx.BranchMerged(ctx, s.repo.WorktreeRoot, r.BranchHint, s.repo.Branch, r.CommitSHA) {
			rep.MergedDeadEnds = append(rep.MergedDeadEnds, r.ID)
			// Mark unconditionally so dry-run duplicate detection matches apply=true.
			archivedSet[r.ID] = true
			if apply {
				if err := s.store.Archive(ctx, s.repo.RepoID, r.ID); err != nil {
					return ConsolidateReport{}, fmt.Errorf("archive merged dead_end %s: %w", r.ID, err)
				}
				rep.ArchivedCount++
			}
			continue
		}
		drift := s.computeFullDrift(ctx, r, cache)
		if len(drift.MissingSymbols) > 0 {
			rep.MissingSymbolIDs = append(rep.MissingSymbolIDs, r.ID)
		}
	}

	// Detect strictly-guarded near-duplicate active records (same kind, strictly newer timestamp,
	// path subsumption, compatible symbols/scope, no polarity/antonym/numeric conflict, sim >= 0.90).
	supersededSet := make(map[string]bool)
	for i := 0; i < len(active); i++ {
		if archivedSet[active[i].ID] || supersededSet[active[i].ID] {
			continue
		}
		for j := i + 1; j < len(active); j++ {
			if archivedSet[active[j].ID] || supersededSet[active[j].ID] {
				continue
			}
			a, b := active[i], active[j]
			if a.Kind != b.Kind || !pathsOverlap(a.PathGlobs, b.PathGlobs) {
				continue
			}
			va, okA := vecMap[a.ID]
			vb, okB := vecMap[b.ID]
			if !okA || !okB {
				continue
			}
			sim := embed.CosineSimilarity(va, vb)
			if !canAutoSupersede(a, b, sim) {
				continue
			}
			if apply {
				if err := s.store.Supersede(ctx, s.repo.RepoID, b.ID, a.ID); err != nil {
					return ConsolidateReport{}, fmt.Errorf("supersede %s with %s: %w", b.ID, a.ID, err)
				}
				rep.SupersededCount++
			}
			supersededSet[b.ID] = true
			rep.DuplicatePairs = append(rep.DuplicatePairs, DuplicatePair{
				OlderID:    b.ID,
				NewerID:    a.ID,
				Similarity: math.Round(sim*1000) / 1000,
				OlderText:  b.Summary,
				NewerText:  a.Summary,
			})
		}
	}
	return rep, nil
}

// DoctorReport captures full operational health diagnostics and applied repairs.
type DoctorReport struct {
	Healthy             bool                  `json:"healthy"`
	Integrity           store.IntegrityReport `json:"integrity"`
	Embedder            string                `json:"embedder"`
	MissingVectors      int                   `json:"missing_vectors"`
	SecretFlaggedIDs    []string              `json:"secret_flagged_ids,omitempty"`
	LedgerFilePresent   bool                  `json:"ledger_file_present"`
	NotesRefPresent     bool                  `json:"notes_ref_present"`
	RepairedPermissions bool                  `json:"repaired_permissions,omitempty"`
	RebuiltFTSRows      int                   `json:"rebuilt_fts_rows,omitempty"`
	PrunedOrphanEdges   int64                 `json:"pruned_orphan_edges,omitempty"`
	BackfilledVectors   int                   `json:"backfilled_vectors,omitempty"`
}

// DoctorAt runs operational health diagnostics (and optional repairs when fix=true) for workDir/dbOverride
// without mutating permissions before inspection, gracefully reporting corrupt or missing SQLite stores.
func DoctorAt(ctx context.Context, workDir, dbOverride string, fix bool) (DoctorReport, error) {
	// Non-mutating discovery: a diagnostic run must not persist <commonDir>/engram/repo_id while
	// inspecting. The fix=true branch persists it explicitly as part of the repair.
	info, err := gitctx.DiscoverReadOnly(ctx, workDir)
	if err != nil {
		return DoctorReport{}, err
	}
	dbPath, isManaged := resolveDBPath(info, dbOverride)

	unhealthyReport := func(msg string) DoctorReport {
		dirOK, fileOK, sidecarOK := inspectPermModes(dbPath)
		rep := DoctorReport{
			Healthy: false,
			Integrity: store.IntegrityReport{
				SQLiteIntegrityOK: false,
				IntegrityMessage:  msg,
				DirModeOK:         dirOK,
				FileModeOK:        fileOK,
				SidecarModeOK:     sidecarOK,
			},
			Embedder:        embed.FromEnv().Name(),
			NotesRefPresent: gitctx.NotesRefPresent(ctx, info.WorktreeRoot),
		}
		if _, rerr := gitctx.ReadLedgerFile(info.WorktreeRoot); rerr == nil {
			rep.LedgerFilePresent = true
		}
		return rep
	}

	if !fix {
		if _, statErr := os.Stat(dbPath); os.IsNotExist(statErr) {
			return unhealthyReport("database file not initialized: " + dbPath), nil
		}
		svc, err := OpenReadOnly(ctx, workDir, dbOverride)
		if err != nil {
			if ctx.Err() != nil {
				return DoctorReport{}, ctx.Err()
			}
			return unhealthyReport(err.Error()), nil
		}
		defer svc.Close()

		rep, err := svc.Doctor(ctx, false)
		if err != nil {
			if ctx.Err() != nil {
				return DoctorReport{}, ctx.Err()
			}
			return unhealthyReport(err.Error()), nil
		}
		return rep, nil
	}

	// fix=true: open with ReadOnlyPermsCheck=true so Doctor(ctx, true) sees real pre-repair permissions
	// and explicitly reports RepairedPermissions=true after repairing them.
	st, err := store.OpenWithOptions(dbPath, store.OpenOptions{
		ReadOnlyPermsCheck: true,
		ManagedDir:         isManaged,
	})
	if err != nil {
		if ctx.Err() != nil {
			return DoctorReport{}, ctx.Err()
		}
		return unhealthyReport(err.Error()), nil
	}
	defer st.Close()

	if isManaged && info.HeadSHA != "" {
		_ = gitctx.PersistRepoID(info.CommonDir, info.RepoID)
	}
	if info.HeadSHA != "" && info.FallbackRepoID != "" && info.RepoID != info.FallbackRepoID {
		if _, err := st.MigrateRepoID(ctx, info.FallbackRepoID, info.RepoID); err != nil {
			return DoctorReport{}, fmt.Errorf("migrate unborn repo_id: %w", err)
		}
	}
	svc := &Service{
		repo:      info,
		store:     st,
		embedder:  embed.FromEnv(),
		managedDB: isManaged,
	}
	rep, err := svc.Doctor(ctx, true)
	if err != nil {
		if ctx.Err() != nil {
			return DoctorReport{}, ctx.Err()
		}
		return unhealthyReport(err.Error()), nil
	}
	return rep, nil
}

// Doctor audits DB integrity, permissions, FTS parity, vectors, orphan edges, and secret hygiene.
func (s *Service) Doctor(ctx context.Context, fix bool) (DoctorReport, error) {
	model := s.EmbedderName()
	integ, err := s.store.CheckIntegrity(ctx, s.repo.RepoID, model)
	if err != nil {
		return DoctorReport{}, err
	}

	rep := DoctorReport{
		Integrity: integ,
		Embedder:  model,
	}

	if fix {
		if (s.managedDB && !integ.DirModeOK) || !integ.FileModeOK || !integ.SidecarModeOK {
			if err := s.store.RepairPermissions(); err != nil {
				return DoctorReport{}, fmt.Errorf("repair permissions: %w", err)
			}
			rep.RepairedPermissions = true
		}
		if !integ.FTSInSync {
			n, err := s.store.RebuildFTS(ctx)
			if err != nil {
				return DoctorReport{}, fmt.Errorf("rebuild fts: %w", err)
			}
			rep.RebuiltFTSRows = n
		}
		if integ.OrphanEdgeCount > 0 {
			n, err := s.store.PruneOrphanEdges(ctx, s.repo.RepoID)
			if err != nil {
				return DoctorReport{}, fmt.Errorf("prune orphan edges: %w", err)
			}
			rep.PrunedOrphanEdges = n
		}
		n, _, err := s.backfillMissingVectors(ctx)
		if err != nil {
			return DoctorReport{}, fmt.Errorf("backfill vectors: %w", err)
		}
		rep.BackfilledVectors = n

		// Refresh integrity snapshot after repairs.
		refreshed, err := s.store.CheckIntegrity(ctx, s.repo.RepoID, model)
		if err != nil {
			return DoctorReport{}, fmt.Errorf("re-check integrity after repairs: %w", err)
		}
		rep.Integrity = refreshed
	}

	missingVecs, err := s.store.ListMissingVectorRecords(ctx, s.repo.RepoID, model)
	if err != nil {
		return DoctorReport{}, fmt.Errorf("list missing vectors: %w", err)
	}
	rep.MissingVectors = len(missingVecs)

	// Scan all stored records and edges through the secret firewall to guarantee zero secret drift.
	allRecs, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{})
	if err != nil {
		return DoctorReport{}, fmt.Errorf("list records for secret scan: %w", err)
	}
	for _, r := range allRecs {
		recCopy := r
		if _, err := checkRecordSecrets(&recCopy, false); err != nil {
			rep.SecretFlaggedIDs = append(rep.SecretFlaggedIDs, r.ID)
		}
	}

	allEdges, err := s.store.ListEdges(ctx, s.repo.RepoID)
	if err != nil {
		return DoctorReport{}, fmt.Errorf("list edges for secret scan: %w", err)
	}
	for _, e := range allEdges {
		if _, err := redact.Check(e.Note, false); err != nil {
			rep.SecretFlaggedIDs = append(rep.SecretFlaggedIDs, e.ID)
		}
	}

	if _, err := gitctx.ReadLedgerFile(s.repo.WorktreeRoot); err == nil {
		rep.LedgerFilePresent = true
	}
	rep.NotesRefPresent = gitctx.NotesRefPresent(ctx, s.repo.WorktreeRoot)

	dirOK := !s.managedDB || rep.Integrity.DirModeOK
	rep.Healthy = rep.Integrity.SQLiteIntegrityOK &&
		dirOK &&
		rep.Integrity.FileModeOK &&
		rep.Integrity.SidecarModeOK &&
		rep.Integrity.FTSInSync &&
		rep.Integrity.OrphanEdgeCount == 0 &&
		rep.MissingVectors == 0 &&
		len(rep.SecretFlaggedIDs) == 0

	return rep, nil
}

// List returns repository records matching filter.
func (s *Service) List(ctx context.Context, f store.ListFilter) ([]memory.Record, error) {
	recs, err := s.store.List(ctx, s.repo.RepoID, f)
	if err != nil {
		return nil, err
	}
	if recs == nil {
		recs = []memory.Record{}
	}
	return recs, nil
}

// Get retrieves a single record by ID within the current repository.
func (s *Service) Get(ctx context.Context, id string) (memory.Record, error) {
	return s.store.Get(ctx, s.repo.RepoID, id)
}

// Supersede marks oldID as superseded by newID.
func (s *Service) Supersede(ctx context.Context, oldID, newID string) error {
	return s.store.Supersede(ctx, s.repo.RepoID, oldID, newID)
}

// Verify confirms an active memory still holds at current HEAD, verifies all anchored symbols
// resolve on disk, refreshes AST symbol anchors, and restores confidence=1.0.
func (s *Service) Verify(ctx context.Context, id string) (memory.Record, error) {
	s.RefreshGit(ctx)
	if strings.TrimSpace(s.repo.HeadSHA) == "" {
		return memory.Record{}, errors.New("cannot verify record without a HEAD commit")
	}
	existing, err := s.store.Get(ctx, s.repo.RepoID, strings.TrimSpace(id))
	if err != nil {
		return memory.Record{}, err
	}
	if existing.Status != memory.StatusActive {
		return memory.Record{}, fmt.Errorf("cannot verify %s record %s (only active records can be verified)", existing.Status, existing.ID)
	}
	var refreshedAnchors []memory.SymbolAnchor
	if len(existing.Symbols) > 0 {
		refreshedAnchors = symcheck.CaptureAnchors(s.repo.WorktreeRoot, existing.PathGlobs, existing.Symbols)
		found := make(map[string]struct{}, len(refreshedAnchors)*2)
		for _, anc := range refreshedAnchors {
			found[anc.Symbol] = struct{}{}
			if idx := strings.LastIndexByte(anc.Symbol, '.'); idx >= 0 && idx+1 < len(anc.Symbol) {
				found[anc.Symbol[idx+1:]] = struct{}{}
			}
		}
		var missing []string
		for _, sym := range existing.Symbols {
			sym = strings.TrimSpace(sym)
			if sym == "" {
				continue
			}
			if _, ok := found[sym]; !ok {
				missing = append(missing, sym)
			}
		}
		if len(missing) > 0 {
			return memory.Record{}, fmt.Errorf("cannot verify %s: anchored symbol(s) missing on disk: %s (supersede or archive this memory instead)", existing.ID, strings.Join(missing, ", "))
		}
	}
	return s.store.Reanchor(ctx, s.repo.RepoID, existing.ID, s.repo.HeadSHA, s.repo.Branch, refreshedAnchors)
}

// Archive archives a record by ID.
func (s *Service) Archive(ctx context.Context, id string) error {
	return s.store.Archive(ctx, s.repo.RepoID, id)
}

type edgeLine struct {
	Type string `json:"type"`
	memory.Edge
}

// ExportJSONL writes all records and graph edges for the current repository as deterministic JSONL,
// validating and buffering the complete payload in memory before emitting any bytes to w.
func (s *Service) ExportJSONL(ctx context.Context, w io.Writer) (int, error) {
	recs, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{})
	if err != nil {
		return 0, err
	}
	sort.Slice(recs, func(i, j int) bool {
		if !recs[i].CreatedAt.Equal(recs[j].CreatedAt) {
			return recs[i].CreatedAt.Before(recs[j].CreatedAt)
		}
		return recs[i].ID < recs[j].ID
	})

	edges, err := s.store.ListEdges(ctx, s.repo.RepoID)
	if err != nil {
		return 0, fmt.Errorf("list edges for export: %w", err)
	}
	sort.Slice(edges, func(i, j int) bool {
		if !edges[i].CreatedAt.Equal(edges[j].CreatedAt) {
			return edges[i].CreatedAt.Before(edges[j].CreatedAt)
		}
		return edges[i].ID < edges[j].ID
	})

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, rec := range recs {
		recCopy := rec
		if _, err := checkRecordSecrets(&recCopy, false); err != nil {
			return 0, fmt.Errorf("export blocked by secret firewall on %s: %w", rec.ID, err)
		}
		if err := enc.Encode(rec); err != nil {
			return 0, err
		}
	}
	for _, e := range edges {
		if _, err := redact.Check(e.Note, false); err != nil {
			return 0, fmt.Errorf("export blocked by secret firewall on edge %s: %w", e.ID, err)
		}
		if err := enc.Encode(edgeLine{Type: "edge", Edge: e}); err != nil {
			return 0, err
		}
	}

	if buf.Len() > 0 {
		if _, err := w.Write(buf.Bytes()); err != nil {
			return 0, err
		}
	}
	return len(recs), nil
}

// ImportStats summarizes an idempotent JSONL import or Git sync pull.
type ImportStats struct {
	Imported      int `json:"imported"`
	Updated       int `json:"updated"`
	EdgesImported int `json:"edges_imported,omitempty"`
	Skipped       int `json:"skipped"`
	Rejected      int `json:"rejected"`
}

type edgeKey struct {
	fromID   string
	toID     string
	relation memory.Relation
}

// ImportJSONL imports records and edges from JSONL, enforcing repo scope, secret firewall checks,
// full LWW convergence, and vector indexing without a 4 MiB line-length cap.
func (s *Service) ImportJSONL(ctx context.Context, r io.Reader, allowRedact bool) (ImportStats, error) {
	return s.importJSONLStreams(ctx, []io.Reader{r}, allowRedact)
}

func (s *Service) importJSONLStreams(ctx context.Context, streams []io.Reader, allowRedact bool) (ImportStats, error) {
	var stats ImportStats

	existingEdges, err := s.store.ListEdges(ctx, s.repo.RepoID)
	if err != nil {
		return stats, fmt.Errorf("list existing edges: %w", err)
	}
	existingEdgeMap := make(map[edgeKey]memory.Edge, len(existingEdges))
	for _, e := range existingEdges {
		existingEdgeMap[edgeKey{e.FromID, e.ToID, e.Relation}] = e
	}

	var pendingEdges []memory.Edge

	// Pass 1: Process ALL record lines across all streams before applying ANY edges.
	for _, r := range streams {
		err := readJSONLLines(r, func(line string) error {
			var probe struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal([]byte(line), &probe); err != nil {
				stats.Rejected++
				return nil
			}
			if probe.Type == "edge" {
				var el edgeLine
				if err := json.Unmarshal([]byte(line), &el); err == nil {
					pendingEdges = append(pendingEdges, el.Edge)
				} else {
					stats.Rejected++
				}
				return nil
			}

			var rec memory.Record
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				stats.Rejected++
				return nil
			}
			// Run secret firewall across ALL fields BEFORE both MergeLifecycle and Insert.
			if _, err := checkRecordSecrets(&rec, allowRedact); err != nil {
				stats.Rejected++
				return nil
			}

			if rec.ID != "" {
				_, gerr := s.store.Get(ctx, s.repo.RepoID, rec.ID)
				if gerr == nil {
					updated, merr := s.store.MergeLifecycle(ctx, s.repo.RepoID, rec)
					if merr != nil {
						stats.Rejected++
					} else if updated {
						stats.Updated++
						if merged, err := s.store.Get(ctx, s.repo.RepoID, rec.ID); err == nil {
							s.indexRecordVector(ctx, merged)
						}
					} else {
						stats.Skipped++
					}
					return nil
				}
				if !errors.Is(gerr, store.ErrNotFound) {
					return gerr
				}
			}

			rec.RepoID = s.repo.RepoID
			saved, err := s.store.Insert(ctx, rec)
			if err != nil {
				stats.Rejected++
				return nil
			}
			s.indexRecordVector(ctx, saved)
			stats.Imported++
			return nil
		})
		if err != nil {
			return stats, err
		}
	}

	// Pass 2: Import all collected edges after every record from every stream is present.
	for _, e := range pendingEdges {
		noteRes, err := redact.Check(e.Note, allowRedact)
		if err != nil {
			stats.Rejected++
			continue
		}
		e.RepoID = s.repo.RepoID
		e.Note = noteRes.Text
		key := edgeKey{e.FromID, e.ToID, e.Relation}
		prev, existed := existingEdgeMap[key]

		savedEdge, err := s.store.AddEdge(ctx, e)
		if err != nil {
			stats.Rejected++
			continue
		}
		if !existed {
			stats.EdgesImported++
			existingEdgeMap[key] = savedEdge
		} else if savedEdge.Note != prev.Note || !savedEdge.ValidTo.Equal(prev.ValidTo) {
			stats.Updated++
			existingEdgeMap[key] = savedEdge
		} else {
			stats.Skipped++
		}
	}
	return stats, nil
}

// SyncNotesPush pulls/merges existing notes from refs/notes/engram, exports the merged redacted
// repository ledger onto HEAD, and prunes superseded note snapshots on older commits.
func (s *Service) SyncNotesPush(ctx context.Context) (int, error) {
	s.RefreshGit(ctx)
	if strings.TrimSpace(s.repo.HeadSHA) == "" {
		return 0, errors.New("cannot write git notes without a HEAD commit")
	}
	if gitctx.NotesRefPresent(ctx, s.repo.WorktreeRoot) {
		if _, err := s.SyncNotesPull(ctx, false); err != nil {
			return 0, fmt.Errorf("merge existing notes before push: %w", err)
		}
	}
	var buf bytes.Buffer
	count, err := s.ExportJSONL(ctx, &buf)
	if err != nil {
		return 0, err
	}
	if err := gitctx.WriteNotesLedger(ctx, s.repo.WorktreeRoot, s.repo.HeadSHA, buf.Bytes()); err != nil {
		return 0, err
	}
	if _, err := gitctx.PruneNotesExcept(ctx, s.repo.WorktreeRoot, s.repo.HeadSHA); err != nil {
		return count, fmt.Errorf("prune superseded notes: %w", err)
	}
	return count, nil
}

// SyncNotesPull imports records and edges across all notes under refs/notes/engram in two passes
// (all records first, then all edges) idempotently.
func (s *Service) SyncNotesPull(ctx context.Context, allowRedact bool) (ImportStats, error) {
	payloads, err := gitctx.ReadNotesLedgers(ctx, s.repo.WorktreeRoot)
	if err != nil {
		return ImportStats{}, err
	}
	if len(payloads) == 0 {
		return ImportStats{}, nil
	}
	readers := make([]io.Reader, 0, len(payloads))
	for _, p := range payloads {
		readers = append(readers, bytes.NewReader(p))
	}
	return s.importJSONLStreams(ctx, readers, allowRedact)
}

// SyncLedgerPush exports the redacted JSONL ledger into repo-tracked .engram/ledger.jsonl.
func (s *Service) SyncLedgerPush(ctx context.Context) (int, string, error) {
	var buf bytes.Buffer
	count, err := s.ExportJSONL(ctx, &buf)
	if err != nil {
		return 0, "", err
	}
	path, err := gitctx.WriteLedgerFile(s.repo.WorktreeRoot, buf.Bytes())
	if err != nil {
		return 0, "", err
	}
	return count, path, nil
}

// SyncLedgerPull imports records and edges from repo-tracked .engram/ledger.jsonl idempotently.
func (s *Service) SyncLedgerPull(ctx context.Context, allowRedact bool) (ImportStats, error) {
	raw, err := gitctx.ReadLedgerFile(s.repo.WorktreeRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return ImportStats{}, nil
		}
		return ImportStats{}, err
	}
	return s.ImportJSONL(ctx, bytes.NewReader(raw), allowRedact)
}

// ExtractCommit parses Engram-* trailers from a Git commit message and records them.
func (s *Service) ExtractCommit(ctx context.Context, ref string, allowRedact bool) ([]memory.Record, error) {
	s.RefreshGit(ctx)
	ci, err := gitctx.ReadCommit(ctx, s.repo.WorktreeRoot, ref)
	if err != nil {
		return nil, err
	}
	entries := parseCommitTrailers(ci.Message)
	if len(entries) == 0 {
		return []memory.Record{}, nil
	}
	paths := ci.Files
	if len(paths) == 0 {
		paths = []string{"**"}
	}
	created := make([]memory.Record, 0, len(entries))
	for _, e := range entries {
		res, err := s.Record(ctx, RecordInput{
			Kind:        e.kind,
			Summary:     e.summary,
			Detail:      fmt.Sprintf("Extracted from commit %s", shortSHA(ci.SHA)),
			PathGlobs:   paths,
			CommitSHA:   ci.SHA,
			BranchHint:  ci.Branch,
			Tags:        []string{"git-trailer"},
			AllowRedact: allowRedact,
		})
		if err != nil {
			if strings.Contains(err.Error(), "duplicate active") {
				continue
			}
			return created, err
		}
		created = append(created, res.Record)
	}
	return created, nil
}

// ---------- Internal Helpers ----------

func (s *Service) recordEmbeddingText(r memory.Record) string {
	var b strings.Builder
	b.WriteString(r.Summary)
	if r.Detail != "" {
		b.WriteByte(' ')
		b.WriteString(r.Detail)
	}
	if len(r.Symbols) > 0 {
		b.WriteByte(' ')
		b.WriteString(strings.Join(r.Symbols, " "))
	}
	if len(r.Tags) > 0 {
		b.WriteByte(' ')
		b.WriteString(strings.Join(r.Tags, " "))
	}
	return b.String()
}

func (s *Service) indexRecordVector(ctx context.Context, r memory.Record) ([]float32, string) {
	if s.embedder == nil {
		return nil, ""
	}
	vec, model, err := embed.EmbedWithModel(ctx, s.embedder, s.recordEmbeddingText(r))
	if err != nil || len(vec) == 0 || model == "" {
		return nil, ""
	}
	_ = s.store.PutVector(ctx, s.repo.RepoID, r.ID, model, vec)
	return vec, model
}

func (s *Service) backfillMissingVectors(ctx context.Context) (int, string, error) {
	if s.readOnly {
		// Read-only handles never embed-and-store vectors: PutVector is a write.
		return 0, s.EmbedderName(), nil
	}
	if s.embedder == nil {
		return 0, "", nil
	}
	missing, err := s.store.ListMissingVectorRecords(ctx, s.repo.RepoID, s.embedder.Name())
	if err != nil || len(missing) == 0 {
		return 0, "", err
	}
	count := 0
	lastModel := ""
	for _, r := range missing {
		if vec, model := s.indexRecordVector(ctx, r); len(vec) > 0 && model != "" {
			count++
			lastModel = model
		}
	}
	return count, lastModel, nil
}

func (s *Service) detectConflicts(ctx context.Context, saved memory.Record, savedVec []float32, vecModel string, existing []memory.Record, supersededID string) []memory.ConflictHint {
	if len(existing) == 0 || len(savedVec) == 0 {
		return nil
	}
	if vecModel == "" {
		vecModel = s.EmbedderName()
	}
	vecMap, err := s.store.ListVectors(ctx, s.repo.RepoID, vecModel)
	if err != nil {
		return nil
	}
	var hints []memory.ConflictHint
	for _, ex := range existing {
		if ex.ID == saved.ID || ex.ID == supersededID {
			continue
		}
		overlap := overlappingPaths(saved.PathGlobs, ex.PathGlobs)
		if len(overlap) == 0 {
			continue
		}
		exVec, ok := vecMap[ex.ID]
		if !ok {
			var exModel string
			exVec, exModel = s.indexRecordVector(ctx, ex)
			if exModel != vecModel {
				continue
			}
		}
		sim := embed.CosineSimilarity(savedVec, exVec)
		if sim >= 0.55 {
			hints = append(hints, memory.ConflictHint{
				ExistingID:   ex.ID,
				Kind:         ex.Kind,
				Summary:      ex.Summary,
				Similarity:   math.Round(sim*1000) / 1000,
				OverlapPaths: overlap,
				Suggestion:   fmt.Sprintf("overlapping active %s; consider `engram supersede %s %s` or `engram link %s contradicts %s`", ex.Kind, ex.ID, saved.ID, saved.ID, ex.ID),
			})
		}
	}
	sort.Slice(hints, func(i, j int) bool { return hints[i].Similarity > hints[j].Similarity })
	if len(hints) > 3 {
		hints = hints[:3]
	}
	return hints
}

func (s *Service) computeFullDrift(ctx context.Context, rec memory.Record, cache map[string]memory.DriftInfo) memory.DriftInfo {
	key := rec.CommitSHA + "\x00" + strings.Join(rec.PathGlobs, "\x00")
	drift, ok := cache[key]
	if !ok {
		drift = gitctx.ComputeDrift(ctx, s.repo.WorktreeRoot, rec.CommitSHA, s.repo.HeadSHA, rec.PathGlobs)
		cache[key] = drift
	}
	if len(rec.SymbolAnchors) > 0 {
		sd := symcheck.VerifyAnchors(s.repo.WorktreeRoot, rec.SymbolAnchors)
		drift.MissingSymbols = sd.MissingSymbols
		drift.ChangedSignatures = sd.ChangedSignatures
		if len(sd.MissingSymbols) > 0 {
			drift.Level = memory.FreshnessStale
			msg := "missing/renamed symbol(s): " + strings.Join(sd.MissingSymbols, ", ")
			if drift.Note == "" {
				drift.Note = msg
			} else {
				drift.Note += "; " + msg
			}
		} else if len(sd.ChangedSignatures) > 0 {
			if drift.Level == memory.FreshnessFresh || drift.Level == memory.FreshnessUnknown {
				drift.Level = memory.FreshnessAging
			} else if drift.CommitsSince >= 2 {
				drift.Level = memory.FreshnessStale
			}
			msg := "symbol signature changed: " + strings.Join(sd.ChangedSignatures, ", ")
			if drift.Note == "" {
				drift.Note = msg
			} else {
				drift.Note += "; " + msg
			}
		}
	}
	return drift
}

type trailerEntry struct {
	kind    memory.Kind
	summary string
}

func parseCommitTrailers(msg string) []trailerEntry {
	prefixMap := map[string]memory.Kind{
		"engram-decision:":  memory.KindDecision,
		"engram-pitfall:":   memory.KindPitfall,
		"engram-invariant:": memory.KindInvariant,
		"engram-dead-end:":  memory.KindDeadEnd,
		"engram-dead_end:":  memory.KindDeadEnd,
	}
	var out []trailerEntry
	for _, line := range strings.Split(msg, "\n") {
		trimmed := strings.TrimSpace(line)
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(trimmed[:colon+1])
		if kind, ok := prefixMap[key]; ok {
			val := strings.TrimSpace(trimmed[colon+1:])
			if val != "" {
				out = append(out, trailerEntry{kind: kind, summary: val})
			}
		}
	}
	return out
}

// ---------- Progressive Disclosure Markdown Formatters ----------

// FormatRecordCard renders a summary-tier card (backwards compatible).
func FormatRecordCard(sr memory.ScoredRecord) string {
	return FormatRecordCardAt(sr, memory.DetailSummary)
}

// FormatRecordCardAt renders a record at index, summary, or full progressive-disclosure verbosity.
func FormatRecordCardAt(sr memory.ScoredRecord, level memory.DetailLevel) string {
	r := sr.Record
	var b strings.Builder
	freshTag := string(sr.Drift.Level)
	if freshTag == "" {
		freshTag = "unknown"
	}

	switch level {
	case memory.DetailIndex:
		fullTok := memory.EstimateTokens(r.Detail)
		tokHint := ""
		if fullTok > 0 {
			tokHint = fmt.Sprintf(" (+~%dtok)", fullTok)
		}
		fmt.Fprintf(&b, "- [%s | %s | %s] %s%s\n", strings.ToUpper(string(r.Kind)), r.ID, freshTag, r.Summary, tokHint)
		return b.String()

	case memory.DetailFull:
		if sr.Drift.Note != "" {
			freshTag += ": " + sr.Drift.Note
		}
		fmt.Fprintf(&b, "- [%s | %s | %s | status=%s] %s\n",
			strings.ToUpper(string(r.Kind)), r.ID, freshTag, r.Status, r.Summary)
		if r.Detail != "" {
			fmt.Fprintf(&b, "  Detail: %s\n", r.Detail)
		}
		fmt.Fprintf(&b, "  Anchor: paths=[%s]", strings.Join(r.PathGlobs, ", "))
		if r.CommitSHA != "" {
			fmt.Fprintf(&b, " commit=%s", shortSHA(r.CommitSHA))
		}
		if r.BranchHint != "" {
			fmt.Fprintf(&b, " branch=%s", r.BranchHint)
		}
		if len(r.Symbols) > 0 {
			fmt.Fprintf(&b, " symbols=[%s]", strings.Join(r.Symbols, ", "))
		}
		if len(r.Tags) > 0 {
			fmt.Fprintf(&b, " tags=[%s]", strings.Join(r.Tags, ", "))
		}
		if len(sr.Channels) > 0 {
			fmt.Fprintf(&b, " via=[%s]", strings.Join(sr.Channels, "+"))
		}
		b.WriteByte('\n')
		if !r.ValidFrom.IsZero() || !r.ValidTo.IsZero() {
			vt := "present"
			if !r.ValidTo.IsZero() {
				vt = r.ValidTo.Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "  Validity: %s -> %s (confidence=%.2f, recalls=%d)\n",
				r.ValidFrom.Format("2006-01-02"), vt, r.EffectiveConfidence(), r.AccessCount)
		}
		for _, e := range sr.Edges {
			fmt.Fprintf(&b, "  Edge: %s --[%s]--> %s", e.FromID, e.Relation, e.ToID)
			if e.Note != "" {
				fmt.Fprintf(&b, " (%s)", e.Note)
			}
			b.WriteByte('\n')
		}
		return b.String()

	default: // DetailSummary
		if sr.Drift.Note != "" {
			freshTag += ": " + sr.Drift.Note
		}
		fmt.Fprintf(&b, "- [%s | %s | %s] %s\n", strings.ToUpper(string(r.Kind)), r.ID, freshTag, r.Summary)
		if r.Detail != "" {
			snippet := r.Detail
			if runes := []rune(snippet); len(runes) > 180 {
				snippet = string(runes[:177]) + "..."
			}
			fmt.Fprintf(&b, "  Detail: %s\n", snippet)
		}
		fmt.Fprintf(&b, "  Anchor: paths=[%s]", strings.Join(r.PathGlobs, ", "))
		if r.CommitSHA != "" {
			fmt.Fprintf(&b, " commit=%s", shortSHA(r.CommitSHA))
		}
		if r.BranchHint != "" {
			fmt.Fprintf(&b, " branch=%s", r.BranchHint)
		}
		if len(r.Symbols) > 0 {
			fmt.Fprintf(&b, " symbols=[%s]", strings.Join(r.Symbols, ", "))
		}
		if len(r.Tags) > 0 {
			fmt.Fprintf(&b, " tags=[%s]", strings.Join(r.Tags, ", "))
		}
		b.WriteByte('\n')
		return b.String()
	}
}

func recallHeaderText(out RecallOutput) string {
	var b strings.Builder
	level := out.DetailLevel
	if level == "" {
		level = memory.DetailSummary
	}
	fmt.Fprintf(&b, "## Engram Memory Recall [%s] (%d/%d shown, ~%d/%d tokens)\n",
		level, len(out.Records), out.TotalMatched, out.UsedTokens, out.MaxTokens)
	if !out.AsOf.IsZero() {
		fmt.Fprintf(&b, "Point-in-time: %s\n", out.AsOf.Format(time.RFC3339))
	}
	if len(out.TargetPaths) > 0 {
		b.WriteString(formatRecallScopeLine(out.TargetPaths, out.InferredPaths, out.MaxTokens))
	}
	return b.String()
}

func recallFooterText(omittedCount, omittedByLimit, omittedByBudget int) string {
	if omittedCount <= 0 {
		return ""
	}
	switch {
	case omittedByLimit > 0 && omittedByBudget > 0:
		return fmt.Sprintf("\n*(%d lower-ranked record(s) omitted: %d by limit, %d by token budget; use `detail_level=index` or `batch_get` to drill down)*\n",
			omittedCount, omittedByLimit, omittedByBudget)
	case omittedByLimit > 0 && omittedByBudget == 0:
		return fmt.Sprintf("\n*(%d lower-ranked record(s) omitted due to limit; increase `limit` to see more)*\n",
			omittedByLimit)
	default:
		return fmt.Sprintf("\n*(%d lower-ranked record(s) omitted due to token budget; use `detail_level=index` or `batch_get` to drill down)*\n",
			omittedCount)
	}
}

func recallFooterTokens(remaining int, byLimit bool) int {
	if remaining <= 0 {
		return 0
	}
	if byLimit {
		return memory.EstimateTokens(recallFooterText(remaining, remaining, 0))
	}
	return memory.EstimateTokens(recallFooterText(remaining, 0, remaining))
}

// FormatRecallMarkdown renders RecallOutput as concise Markdown for LLM context injection.
func FormatRecallMarkdown(out RecallOutput) string {
	var b strings.Builder
	level := out.DetailLevel
	if level == "" {
		level = memory.DetailSummary
	}
	b.WriteString(recallHeaderText(out))
	if len(out.Records) == 0 {
		b.WriteString("No matching memories found.\n")
		return b.String()
	}
	b.WriteByte('\n')
	for _, sr := range out.Records {
		b.WriteString(FormatRecordCardAt(sr, level))
	}
	b.WriteString(recallFooterText(out.OmittedCount, out.OmittedByLimit, out.OmittedByBudget))
	return b.String()
}

func primeFramingTokens(out PrimeOutput) int {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Living Memory Briefing (branch=%s, HEAD=%s, active=%d, stale=%d)\n",
		out.Repo.Branch, shortSHA(out.Repo.HeadSHA), out.ActiveCount, out.StaleCount)
	if len(out.DirtyFiles) > 0 {
		b.WriteString(formatDirtyFilesLine(out.DirtyFiles, out.MaxTokens))
	}
	b.WriteString("\n\nNext:\n")
	for _, h := range out.WorkflowHints {
		fmt.Fprintf(&b, "- %s\n", h)
	}
	return memory.EstimateTokens(b.String())
}

// FormatPrimeMarkdown renders a SessionStart/PreCompact briefing.
func FormatPrimeMarkdown(out PrimeOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Living Memory Briefing (branch=%s, HEAD=%s, active=%d, stale=%d)\n",
		out.Repo.Branch, shortSHA(out.Repo.HeadSHA), out.ActiveCount, out.StaleCount)
	if len(out.DirtyFiles) > 0 {
		b.WriteString(formatDirtyFilesLine(out.DirtyFiles, out.MaxTokens))
	}
	if len(out.Highlights) == 0 {
		if out.ActiveCount > 0 {
			fmt.Fprintf(&b, "No highlights fit within the current token budget (%d active memory record(s) exist; run `engram list` or increase `--max-tokens`).\n", out.ActiveCount)
		} else {
			b.WriteString("No active memories recorded for this repository yet.\n")
		}
	} else {
		b.WriteByte('\n')
		for _, sr := range out.Highlights {
			b.WriteString(FormatRecordCardAt(sr, memory.DetailIndex))
		}
	}
	if out.OmittedCount > 0 {
		fmt.Fprintf(&b, "... +%d more matching memories.\n", out.OmittedCount)
	}
	b.WriteString("\nNext:\n")
	for _, h := range out.WorkflowHints {
		fmt.Fprintf(&b, "- %s\n", h)
	}
	return b.String()
}

func checkDiffHeaderText(rep CheckDiffReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Diff Guard (branch=%s, files=%d, symbols=%d, governing=%d)\n",
		rep.Branch, len(rep.ChangedFiles), len(rep.ChangedSymbols), rep.TotalMatched)
	if len(rep.ChangedFiles) > 0 {
		fmt.Fprintf(&b, "Changed files: %s\n", strings.Join(rep.ChangedFiles, ", "))
	}
	if len(rep.ChangedSymbols) > 0 {
		fmt.Fprintf(&b, "Touched symbols: %s\n", strings.Join(rep.ChangedSymbols, ", "))
	}
	return b.String()
}

// FormatCheckDiffMarkdown renders a PR/pre-commit architectural review checklist.
func FormatCheckDiffMarkdown(rep CheckDiffReport) string {
	var b strings.Builder
	b.WriteString(checkDiffHeaderText(rep))
	if rep.TotalMatched == 0 {
		b.WriteString("No active architectural invariants or pitfalls govern this diff.\n")
		return b.String()
	}
	writeSection := func(title string, items []memory.ScoredRecord) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n### %s (%d)\n", title, len(items))
		for _, it := range items {
			b.WriteString(FormatRecordCardAt(it, memory.DetailSummary))
		}
	}
	writeSection("Invariants (MUST PRESERVE)", rep.Invariants)
	writeSection("Pitfalls (WATCH OUT)", rep.Pitfalls)
	writeSection("Decisions (CONTEXT)", rep.Decisions)
	writeSection("Dead Ends (AVOID REPEATING)", rep.DeadEnds)
	if rep.OmittedCount > 0 {
		fmt.Fprintf(&b, "\n*(%d lower-priority decision/dead_end record(s) omitted due to token budget; increase `max_tokens` to view all %d governing records)*\n",
			rep.OmittedCount, rep.TotalMatched)
	}
	return b.String()
}

func shortSHA(sha string) string {
	runes := []rune(sha)
	if len(runes) > 7 {
		return string(runes[:7])
	}
	return sha
}
