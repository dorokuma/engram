package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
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
	repo     gitctx.RepoInfo
	store    *store.Store
	embedder embed.Embedder
}

// Open initializes a Service bound to the Git repository containing workDir.
// If dbOverride is non-empty, that SQLite path is used instead of <git-common-dir>/engram/engram.db.
func Open(ctx context.Context, workDir, dbOverride string) (*Service, error) {
	info, err := gitctx.Discover(ctx, workDir)
	if err != nil {
		return nil, err
	}
	dbPath := info.StorePath()
	if strings.TrimSpace(dbOverride) != "" {
		dbPath = dbOverride
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(dbOverride) == "" && info.HeadSHA != "" && info.FallbackRepoID != "" && info.RepoID != info.FallbackRepoID {
		_, _ = st.MigrateRepoID(ctx, info.FallbackRepoID, info.RepoID)
	}
	return &Service{
		repo:     info,
		store:    st,
		embedder: embed.FromEnv(),
	}, nil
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
	if info, err := gitctx.Discover(ctx, s.repo.WorktreeRoot); err == nil {
		if info.HeadSHA != "" && s.repo.HeadSHA == "" && info.RepoID != "" && info.RepoID != s.repo.RepoID {
			_, _ = s.store.MigrateRepoID(ctx, s.repo.RepoID, info.RepoID)
			s.repo.RepoID = info.RepoID
		}
		s.repo.HeadSHA = info.HeadSHA
		s.repo.Branch = info.Branch
	}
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
	_, _ = s.backfillMissingVectors(ctx)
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

// Record validates, runs the secret firewall, captures AST symbol anchors, checks duplicates &
// overlaps, embeds into SQLite vectors, and persists atomically.
func (s *Service) Record(ctx context.Context, in RecordInput) (RecordResult, error) {
	s.RefreshGit(ctx)

	sumRes, err := redact.Check(strings.TrimSpace(in.Summary), in.AllowRedact)
	if err != nil {
		return RecordResult{}, fmt.Errorf("summary: %w", err)
	}
	detRes, err := redact.Check(strings.TrimSpace(in.Detail), in.AllowRedact)
	if err != nil {
		return RecordResult{}, fmt.Errorf("detail: %w", err)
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

	commitSHA := strings.TrimSpace(in.CommitSHA)
	if commitSHA == "" {
		commitSHA = s.repo.HeadSHA
	}
	branch := strings.TrimSpace(in.BranchHint)
	if branch == "" {
		branch = s.repo.Branch
	}

	existingActive, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{
		Status: memory.StatusActive,
	})
	if err != nil {
		return RecordResult{}, err
	}
	if !in.Force {
		for _, ex := range existingActive {
			if ex.Kind == in.Kind && strings.EqualFold(strings.TrimSpace(ex.Summary), sumRes.Text) && sameStrings(ex.PathGlobs, paths) {
				return RecordResult{}, fmt.Errorf("duplicate active %s record already exists (%s); pass force=true to override", in.Kind, ex.ID)
			}
		}
	}

	symbols := memory.NormalizeList(in.Symbols, false)
	anchors := symcheck.CaptureAnchors(s.repo.WorktreeRoot, paths, symbols)

	rec := memory.Record{
		RepoID:        s.repo.RepoID,
		Kind:          in.Kind,
		Status:        memory.StatusActive,
		Summary:       sumRes.Text,
		Detail:        detRes.Text,
		CommitSHA:     commitSHA,
		BranchHint:    branch,
		PathGlobs:     paths,
		Symbols:       symbols,
		SymbolAnchors: anchors,
		Tags:          in.Tags,
		Confidence:    in.Confidence,
	}

	saved, err := s.store.Insert(ctx, rec)
	if err != nil {
		return RecordResult{}, err
	}

	// Compute and persist vector embedding for RRF hybrid search.
	newVec := s.indexRecordVector(ctx, saved)

	// Non-blocking conflict/overlap detection against other active records.
	conflicts := s.detectConflicts(ctx, saved, newVec, existingActive, strings.TrimSpace(in.SupersedesID))

	if strings.TrimSpace(in.SupersedesID) != "" {
		if err := s.store.Supersede(ctx, s.repo.RepoID, strings.TrimSpace(in.SupersedesID), saved.ID); err != nil {
			return RecordResult{}, fmt.Errorf("record saved as %s, but supersede failed: %w", saved.ID, err)
		}
	}

	findings := append([]redact.Finding{}, sumRes.Findings...)
	findings = append(findings, detRes.Findings...)
	return RecordResult{
		Record:             saved,
		RedactedFindings:   findings,
		PotentialConflicts: conflicts,
		InferredPaths:      inferred,
	}, nil
}

// RecallInput configures 4-channel RRF, bi-temporal, progressive-disclosure retrieval.
type RecallInput struct {
	Paths           []string           `json:"paths,omitempty"`
	Symbols         []string           `json:"symbols,omitempty"`
	Query           string             `json:"query,omitempty"`
	Kind            memory.Kind        `json:"kind,omitempty"`
	DetailLevel     memory.DetailLevel `json:"detail_level,omitempty"`
	AsOf            time.Time          `json:"as_of,omitempty"`
	MaxTokens       int                `json:"max_tokens,omitempty"`
	Limit           int                `json:"limit,omitempty"`
	IncludeInactive bool               `json:"include_inactive,omitempty"`
	NoGraph         bool               `json:"no_graph,omitempty"`
}

// RecallOutput returns token-budgeted, drift-annotated memories at the chosen progressive disclosure tier.
type RecallOutput struct {
	RepoID        string                `json:"repo_id"`
	Branch        string                `json:"branch"`
	HeadSHA       string                `json:"head_sha"`
	DetailLevel   memory.DetailLevel    `json:"detail_level"`
	AsOf          time.Time             `json:"as_of,omitempty"`
	TargetPaths   []string              `json:"target_paths,omitempty"`
	TargetSymbols []string              `json:"target_symbols,omitempty"`
	InferredPaths bool                  `json:"inferred_paths,omitempty"`
	Records       []memory.ScoredRecord `json:"records"`
	UsedTokens    int                   `json:"used_tokens"`
	MaxTokens     int                   `json:"max_tokens"`
	TotalMatched  int                   `json:"total_matched"`
	OmittedCount  int                   `json:"omitted_count"`
}

// Recall fetches 4-channel RRF ranked memories, evaluates live Git + AST symbol drift,
// reinforces access counts, and packs results strictly within MaxTokens.
func (s *Service) Recall(ctx context.Context, in RecallInput) (RecallOutput, error) {
	s.RefreshGit(ctx)
	_, _ = s.backfillMissingVectors(ctx)

	maxTokens := in.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	detailLevel := in.DetailLevel
	if detailLevel == "" {
		detailLevel = memory.DetailSummary
	}

	targetPaths := memory.NormalizeList(in.Paths, true)
	targetSymbols := memory.NormalizeList(in.Symbols, false)
	inferred := false
	if len(targetPaths) == 0 && len(targetSymbols) == 0 && strings.TrimSpace(in.Query) == "" && in.AsOf.IsZero() {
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
	if s.embedder != nil && strings.TrimSpace(in.Query) != "" {
		if v, err := s.embedder.Embed(ctx, in.Query); err == nil {
			queryVec = v
		}
	}

	rawHits, err := s.store.Search(ctx, s.repo.RepoID, store.SearchOptions{
		Paths:           targetPaths,
		Symbols:         targetSymbols,
		Query:           in.Query,
		QueryVector:     queryVec,
		VectorModel:     s.EmbedderName(),
		Branch:          s.repo.Branch,
		Kind:            in.Kind,
		AsOf:            in.AsOf,
		IncludeInactive: in.IncludeInactive,
		IncludeGraph:    !in.NoGraph,
	})
	if err != nil {
		return RecallOutput{}, err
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
		return rawHits[i].Record.CreatedAt.After(rawHits[j].Record.CreatedAt)
	})

	totalMatched := len(rawHits)
	packed := make([]memory.ScoredRecord, 0, len(rawHits))
	usedTokens := 0
	var recalledIDs []string
	for _, item := range rawHits {
		if in.Limit > 0 && len(packed) >= in.Limit {
			break
		}
		if detailLevel == memory.DetailFull {
			if edges, err := s.store.EdgesFor(ctx, s.repo.RepoID, item.Record.ID, false); err == nil {
				item.Edges = edges
			}
		}
		cardTokens := memory.EstimateTokens(FormatRecordCardAt(item, detailLevel))
		if len(packed) > 0 && usedTokens+cardTokens > maxTokens {
			break
		}
		packed = append(packed, item)
		usedTokens += cardTokens
		recalledIDs = append(recalledIDs, item.Record.ID)
	}

	if in.AsOf.IsZero() && len(recalledIDs) > 0 {
		_ = s.store.RecordAccess(ctx, s.repo.RepoID, recalledIDs)
	}

	return RecallOutput{
		RepoID:        s.repo.RepoID,
		Branch:        s.repo.Branch,
		HeadSHA:       s.repo.HeadSHA,
		DetailLevel:   detailLevel,
		AsOf:          in.AsOf,
		TargetPaths:   targetPaths,
		TargetSymbols: targetSymbols,
		InferredPaths: inferred,
		Records:       packed,
		UsedTokens:    usedTokens,
		MaxTokens:     maxTokens,
		TotalMatched:  totalMatched,
		OmittedCount:  totalMatched - len(packed),
	}, nil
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

	// Reserve ~80 tokens for header & workflow footer.
	bodyBudget := maxTokens - 80
	if bodyBudget < 80 {
		bodyBudget = 80
	}

	recOut, err := s.Recall(ctx, RecallInput{
		Paths:       scopePaths,
		DetailLevel: memory.DetailIndex,
		MaxTokens:   bodyBudget,
		Limit:       12,
	})
	if err != nil {
		return PrimeOutput{}, err
	}
	// If path-scoped recall found nothing, surface top active invariants/pitfalls repo-wide.
	if len(recOut.Records) == 0 {
		recOut, err = s.Recall(ctx, RecallInput{
			DetailLevel: memory.DetailIndex,
			MaxTokens:   bodyBudget,
			Limit:       8,
		})
		if err != nil {
			return PrimeOutput{}, err
		}
	}

	allActive, _ := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	staleCount := 0
	for _, h := range recOut.Records {
		if h.Drift.Level == memory.FreshnessStale {
			staleCount++
		}
	}

	return PrimeOutput{
		Repo:         s.repo,
		ActiveCount:  len(allActive),
		StaleCount:   staleCount,
		DirtyFiles:   dirty,
		Highlights:   recOut.Records,
		UsedTokens:   recOut.UsedTokens + 75,
		MaxTokens:    maxTokens,
		OmittedCount: recOut.OmittedCount,
		WorkflowHints: []string{
			"Expand shortlisted IDs: engram(action=\"batch_get\", ids=[...]) or `engram show <id>`",
			"Before committing/PR: engram(action=\"check_diff\") or `engram check-diff --staged`",
		},
	}, nil
}

// TimelineInput configures chronological neighborhood expansion around an anchor ID or time window.
type TimelineInput struct {
	AnchorID string      `json:"anchor_id,omitempty"`
	Before   int         `json:"before,omitempty"`
	After    int         `json:"after,omitempty"`
	Branch   string      `json:"branch,omitempty"`
	Kind     memory.Kind `json:"kind,omitempty"`
	Since    time.Time   `json:"since,omitempty"`
	Until    time.Time   `json:"until,omitempty"`
	Limit    int         `json:"limit,omitempty"`
}

// Timeline returns chronological context around an anchor ID or time window with live drift status.
func (s *Service) Timeline(ctx context.Context, in TimelineInput) ([]memory.ScoredRecord, error) {
	s.RefreshGit(ctx)
	recs, err := s.store.Timeline(ctx, s.repo.RepoID, store.TimelineOptions{
		AnchorID: strings.TrimSpace(in.AnchorID),
		Before:   in.Before,
		After:    in.After,
		Branch:   strings.TrimSpace(in.Branch),
		Kind:     in.Kind,
		Since:    in.Since,
		Until:    in.Until,
		Limit:    in.Limit,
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
		edges, _ := s.store.EdgesFor(ctx, s.repo.RepoID, r.ID, false)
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
	if depth <= 0 {
		depth = 2
	}
	nodes, edges, err := s.store.GraphNeighborhood(ctx, s.repo.RepoID, strings.TrimSpace(rootID), depth)
	if err != nil {
		return GraphOutput{}, err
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
}

// CheckDiff inspects staged, working-tree, or base..HEAD changes and surfaces governing codebase memories.
func (s *Service) CheckDiff(ctx context.Context, in CheckDiffInput) (CheckDiffReport, error) {
	s.RefreshGit(ctx)
	files, err := gitctx.DiffFiles(ctx, s.repo.WorktreeRoot, in.Staged, in.BaseRef)
	if err != nil {
		return CheckDiffReport{}, err
	}
	syms := gitctx.DiffChangedSymbols(ctx, s.repo.WorktreeRoot, in.Staged, in.BaseRef)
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
	recOut, err := s.Recall(ctx, RecallInput{
		Paths:       files,
		Symbols:     syms,
		DetailLevel: memory.DetailSummary,
		MaxTokens:   maxTokens,
	})
	if err != nil {
		return CheckDiffReport{}, err
	}
	rep.TotalMatched = len(recOut.Records)
	for _, sr := range recOut.Records {
		switch sr.Record.Kind {
		case memory.KindInvariant:
			rep.Invariants = append(rep.Invariants, sr)
		case memory.KindPitfall:
			rep.Pitfalls = append(rep.Pitfalls, sr)
		case memory.KindDecision:
			rep.Decisions = append(rep.Decisions, sr)
		case memory.KindDeadEnd:
			rep.DeadEnds = append(rep.DeadEnds, sr)
		}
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
				if err := s.store.Archive(ctx, s.repo.RepoID, rec.ID); err == nil {
					rep.AutoArchived = append(rep.AutoArchived, rec.ID)
					continue
				}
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
// When apply=true, safely archives merged dead_ends and supersedes older near-duplicates.
func (s *Service) Consolidate(ctx context.Context, apply bool) (ConsolidateReport, error) {
	s.RefreshGit(ctx)
	_, _ = s.backfillMissingVectors(ctx)

	active, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return ConsolidateReport{}, err
	}
	vecMap, _ := s.store.ListVectors(ctx, s.repo.RepoID, s.EmbedderName())

	rep := ConsolidateReport{Applied: apply}
	cache := make(map[string]memory.DriftInfo)
	archivedSet := make(map[string]bool)

	for _, r := range active {
		if r.Kind == memory.KindDeadEnd && gitctx.BranchMerged(ctx, s.repo.WorktreeRoot, r.BranchHint, s.repo.Branch, r.CommitSHA) {
			rep.MergedDeadEnds = append(rep.MergedDeadEnds, r.ID)
			if apply {
				if err := s.store.Archive(ctx, s.repo.RepoID, r.ID); err == nil {
					rep.ArchivedCount++
					archivedSet[r.ID] = true
				}
			}
			continue
		}
		drift := s.computeFullDrift(ctx, r, cache)
		if len(drift.MissingSymbols) > 0 {
			rep.MissingSymbolIDs = append(rep.MissingSymbolIDs, r.ID)
		}
	}

	// Detect near-duplicate active records (same kind + overlapping paths + vector similarity >= 0.82).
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
			if sim >= 0.82 {
				// active is sorted newest first, so a is newer and b is older.
				rep.DuplicatePairs = append(rep.DuplicatePairs, DuplicatePair{
					OlderID:    b.ID,
					NewerID:    a.ID,
					Similarity: math.Round(sim*1000) / 1000,
					OlderText:  b.Summary,
					NewerText:  a.Summary,
				})
				supersededSet[b.ID] = true
				if apply {
					if err := s.store.Supersede(ctx, s.repo.RepoID, b.ID, a.ID); err == nil {
						rep.SupersededCount++
					}
				}
			}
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
		if !integ.DirModeOK || !integ.FileModeOK {
			if err := s.store.RepairPermissions(); err == nil {
				rep.RepairedPermissions = true
			}
		}
		if !integ.FTSInSync {
			if n, err := s.store.RebuildFTS(ctx); err == nil {
				rep.RebuiltFTSRows = n
			}
		}
		if integ.OrphanEdgeCount > 0 {
			if n, err := s.store.PruneOrphanEdges(ctx, s.repo.RepoID); err == nil {
				rep.PrunedOrphanEdges = n
			}
		}
		if n, err := s.backfillMissingVectors(ctx); err == nil {
			rep.BackfilledVectors = n
		}
		// Refresh integrity snapshot after repairs.
		if refreshed, err := s.store.CheckIntegrity(ctx, s.repo.RepoID, model); err == nil {
			rep.Integrity = refreshed
		}
	}

	missingVecs, _ := s.store.ListMissingVectorRecords(ctx, s.repo.RepoID, model)
	rep.MissingVectors = len(missingVecs)

	// Scan stored records through secret firewall to guarantee zero secret drift.
	allRecs, _ := s.store.List(ctx, s.repo.RepoID, store.ListFilter{})
	for _, r := range allRecs {
		if len(redact.Scan(r.Summary)) > 0 || len(redact.Scan(r.Detail)) > 0 {
			rep.SecretFlaggedIDs = append(rep.SecretFlaggedIDs, r.ID)
		}
	}

	if _, err := gitctx.ReadLedgerFile(s.repo.WorktreeRoot); err == nil {
		rep.LedgerFilePresent = true
	}
	if notes, err := gitctx.ReadNotesLedgers(ctx, s.repo.WorktreeRoot); err == nil && len(notes) > 0 {
		rep.NotesRefPresent = true
	}

	rep.Healthy = rep.Integrity.SQLiteIntegrityOK &&
		rep.Integrity.DirModeOK &&
		rep.Integrity.FileModeOK &&
		rep.Integrity.FTSInSync &&
		rep.Integrity.OrphanEdgeCount == 0 &&
		rep.MissingVectors == 0 &&
		len(rep.SecretFlaggedIDs) == 0

	return rep, nil
}

// List returns repository records matching filter.
func (s *Service) List(ctx context.Context, f store.ListFilter) ([]memory.Record, error) {
	return s.store.List(ctx, s.repo.RepoID, f)
}

// Get retrieves a single record by ID within the current repository.
func (s *Service) Get(ctx context.Context, id string) (memory.Record, error) {
	return s.store.Get(ctx, s.repo.RepoID, id)
}

// Supersede marks oldID as superseded by newID.
func (s *Service) Supersede(ctx context.Context, oldID, newID string) error {
	return s.store.Supersede(ctx, s.repo.RepoID, oldID, newID)
}

// Verify confirms a memory still holds at current HEAD, refreshes AST symbol anchors, and restores confidence=1.0.
func (s *Service) Verify(ctx context.Context, id string) (memory.Record, error) {
	s.RefreshGit(ctx)
	if strings.TrimSpace(s.repo.HeadSHA) == "" {
		return memory.Record{}, errors.New("cannot verify record without a HEAD commit")
	}
	existing, err := s.store.Get(ctx, s.repo.RepoID, strings.TrimSpace(id))
	if err != nil {
		return memory.Record{}, err
	}
	var refreshedAnchors []memory.SymbolAnchor
	if len(existing.Symbols) > 0 {
		refreshedAnchors = symcheck.CaptureAnchors(s.repo.WorktreeRoot, existing.PathGlobs, existing.Symbols)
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
// re-verifying every record and edge note through the secret firewall before emission.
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

	enc := json.NewEncoder(w)
	count := 0
	for _, rec := range recs {
		if _, err := redact.Check(rec.Summary, false); err != nil {
			return count, fmt.Errorf("export blocked by secret firewall on %s: %w", rec.ID, err)
		}
		if _, err := redact.Check(rec.Detail, false); err != nil {
			return count, fmt.Errorf("export blocked by secret firewall on %s: %w", rec.ID, err)
		}
		if err := enc.Encode(rec); err != nil {
			return count, err
		}
		count++
	}

	edges, err := s.store.ListEdges(ctx, s.repo.RepoID)
	if err == nil {
		for _, e := range edges {
			if _, err := redact.Check(e.Note, false); err != nil {
				return count, fmt.Errorf("export blocked by secret firewall on edge %s: %w", e.ID, err)
			}
			if err := enc.Encode(edgeLine{Type: "edge", Edge: e}); err != nil {
				return count, err
			}
		}
	}
	return count, nil
}

// ImportStats summarizes an idempotent JSONL import or Git sync pull.
type ImportStats struct {
	Imported      int `json:"imported"`
	Updated       int `json:"updated"`
	EdgesImported int `json:"edges_imported,omitempty"`
	Skipped       int `json:"skipped"`
	Rejected      int `json:"rejected"`
}

// ImportJSONL imports records and edges from JSONL, enforcing repo scope, secret firewall checks,
// LWW lifecycle convergence, and vector indexing.
func (s *Service) ImportJSONL(ctx context.Context, r io.Reader, allowRedact bool) (ImportStats, error) {
	var stats ImportStats
	var pendingEdges []memory.Edge
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var probe struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal([]byte(line), &probe)
		if probe.Type == "edge" {
			var el edgeLine
			if err := json.Unmarshal([]byte(line), &el); err == nil {
				pendingEdges = append(pendingEdges, el.Edge)
			} else {
				stats.Rejected++
			}
			continue
		}

		var rec memory.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			stats.Rejected++
			continue
		}
		if rec.ID != "" {
			if _, err := s.store.Get(ctx, s.repo.RepoID, rec.ID); err == nil {
				updated, merr := s.store.MergeLifecycle(ctx, s.repo.RepoID, rec)
				if merr != nil {
					stats.Rejected++
				} else if updated {
					stats.Updated++
				} else {
					stats.Skipped++
				}
				continue
			}
		}
		sumRes, err := redact.Check(rec.Summary, allowRedact)
		if err != nil {
			stats.Rejected++
			continue
		}
		detRes, err := redact.Check(rec.Detail, allowRedact)
		if err != nil {
			stats.Rejected++
			continue
		}
		rec.RepoID = s.repo.RepoID
		rec.Summary = sumRes.Text
		rec.Detail = detRes.Text
		saved, err := s.store.Insert(ctx, rec)
		if err != nil {
			stats.Rejected++
			continue
		}
		s.indexRecordVector(ctx, saved)
		stats.Imported++
	}
	if err := scanner.Err(); err != nil {
		return stats, err
	}
	for _, e := range pendingEdges {
		noteRes, err := redact.Check(e.Note, allowRedact)
		if err != nil {
			stats.Rejected++
			continue
		}
		e.RepoID = s.repo.RepoID
		e.Note = noteRes.Text
		if _, err := s.store.AddEdge(ctx, e); err == nil {
			stats.EdgesImported++
		}
	}
	return stats, nil
}

// SyncNotesPush exports the redacted repository ledger into refs/notes/engram on HEAD.
func (s *Service) SyncNotesPush(ctx context.Context) (int, error) {
	s.RefreshGit(ctx)
	var buf bytes.Buffer
	count, err := s.ExportJSONL(ctx, &buf)
	if err != nil {
		return 0, err
	}
	if err := gitctx.WriteNotesLedger(ctx, s.repo.WorktreeRoot, s.repo.HeadSHA, buf.Bytes()); err != nil {
		return 0, err
	}
	return count, nil
}

// SyncNotesPull imports records and edges from refs/notes/engram idempotently.
func (s *Service) SyncNotesPull(ctx context.Context, allowRedact bool) (ImportStats, error) {
	payloads, err := gitctx.ReadNotesLedgers(ctx, s.repo.WorktreeRoot)
	if err != nil {
		return ImportStats{}, err
	}
	var total ImportStats
	for _, p := range payloads {
		st, err := s.ImportJSONL(ctx, bytes.NewReader(p), allowRedact)
		if err != nil {
			return total, err
		}
		total.Imported += st.Imported
		total.Updated += st.Updated
		total.EdgesImported += st.EdgesImported
		total.Skipped += st.Skipped
		total.Rejected += st.Rejected
	}
	return total, nil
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
		return nil, nil
	}
	paths := ci.Files
	if len(paths) == 0 {
		paths = []string{"**"}
	}
	var created []memory.Record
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

func (s *Service) indexRecordVector(ctx context.Context, r memory.Record) []float32 {
	if s.embedder == nil {
		return nil
	}
	vec, err := s.embedder.Embed(ctx, s.recordEmbeddingText(r))
	if err != nil || len(vec) == 0 {
		return nil
	}
	_ = s.store.PutVector(ctx, s.repo.RepoID, r.ID, s.embedder.Name(), vec)
	return vec
}

func (s *Service) backfillMissingVectors(ctx context.Context) (int, error) {
	if s.embedder == nil {
		return 0, nil
	}
	missing, err := s.store.ListMissingVectorRecords(ctx, s.repo.RepoID, s.embedder.Name())
	if err != nil || len(missing) == 0 {
		return 0, err
	}
	count := 0
	for _, r := range missing {
		if vec := s.indexRecordVector(ctx, r); len(vec) > 0 {
			count++
		}
	}
	return count, nil
}

func (s *Service) detectConflicts(ctx context.Context, saved memory.Record, savedVec []float32, existing []memory.Record, supersededID string) []memory.ConflictHint {
	if len(existing) == 0 || len(savedVec) == 0 {
		return nil
	}
	vecMap, _ := s.store.ListVectors(ctx, s.repo.RepoID, s.EmbedderName())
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
			exVec = s.indexRecordVector(ctx, ex)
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
	key := rec.CommitSHA + "|" + strings.Join(rec.PathGlobs, ",")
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
		low := strings.ToLower(trimmed)
		for pref, kind := range prefixMap {
			if strings.HasPrefix(low, pref) {
				val := strings.TrimSpace(trimmed[len(pref):])
				if val != "" {
					out = append(out, trailerEntry{kind: kind, summary: val})
				}
				break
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
			if len(snippet) > 180 {
				snippet = snippet[:177] + "..."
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

// FormatRecallMarkdown renders RecallOutput as concise Markdown for LLM context injection.
func FormatRecallMarkdown(out RecallOutput) string {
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
		src := "explicit"
		if out.InferredPaths {
			src = "auto-detected"
		}
		fmt.Fprintf(&b, "Scope (%s): %s\n", src, strings.Join(out.TargetPaths, ", "))
	}
	if len(out.Records) == 0 {
		b.WriteString("No matching memories found.\n")
		return b.String()
	}
	b.WriteByte('\n')
	for _, sr := range out.Records {
		b.WriteString(FormatRecordCardAt(sr, level))
	}
	if out.OmittedCount > 0 {
		fmt.Fprintf(&b, "\n*(%d lower-ranked record(s) omitted due to token budget; use `detail_level=index` or `batch_get` to drill down)*\n", out.OmittedCount)
	}
	return b.String()
}

// FormatPrimeMarkdown renders a SessionStart/PreCompact briefing.
func FormatPrimeMarkdown(out PrimeOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Living Memory Briefing (branch=%s, HEAD=%s, active=%d, stale=%d)\n",
		out.Repo.Branch, shortSHA(out.Repo.HeadSHA), out.ActiveCount, out.StaleCount)
	if len(out.DirtyFiles) > 0 {
		fmt.Fprintf(&b, "Working files: %s\n", strings.Join(out.DirtyFiles, ", "))
	}
	if len(out.Highlights) == 0 {
		b.WriteString("No active memories recorded for this repository yet.\n")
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

// FormatCheckDiffMarkdown renders a PR/pre-commit architectural review checklist.
func FormatCheckDiffMarkdown(rep CheckDiffReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Diff Guard (branch=%s, files=%d, symbols=%d, governing=%d)\n",
		rep.Branch, len(rep.ChangedFiles), len(rep.ChangedSymbols), rep.TotalMatched)
	if len(rep.ChangedFiles) > 0 {
		fmt.Fprintf(&b, "Changed files: %s\n", strings.Join(rep.ChangedFiles, ", "))
	}
	if len(rep.ChangedSymbols) > 0 {
		fmt.Fprintf(&b, "Touched symbols: %s\n", strings.Join(rep.ChangedSymbols, ", "))
	}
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
	return b.String()
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func pathsOverlap(a, b []string) bool {
	return len(overlappingPaths(a, b)) > 0
}

func overlappingPaths(a, b []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, pa := range a {
		for _, pb := range b {
			if pa == pb || pa == "**" || pb == "**" || strings.HasPrefix(pa, strings.TrimSuffix(pb, "**")) || strings.HasPrefix(pb, strings.TrimSuffix(pa, "**")) {
				key := pa
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					out = append(out, key)
				}
			}
		}
	}
	return out
}
