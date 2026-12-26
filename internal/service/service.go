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
	"sort"
	"strings"

	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/redact"
	"github.com/dorokuma/engram/internal/store"
)

const DefaultMaxTokens = 1200

// Service orchestrates Git context discovery, secret redaction, SQLite storage,
// token-budgeted recall, drift auditing, and Git Notes / JSONL sync.
type Service struct {
	repo  gitctx.RepoInfo
	store *store.Store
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
	return &Service{repo: info, store: st}, nil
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

// InitResult summarizes repository initialization state.
type InitResult struct {
	Repo          gitctx.RepoInfo `json:"repo"`
	DBPath        string          `json:"db_path"`
	ActiveRecords int             `json:"active_records"`
}

// Init verifies store accessibility and reports repository status.
func (s *Service) Init(ctx context.Context) (InitResult, error) {
	active, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{Status: memory.StatusActive})
	if err != nil {
		return InitResult{}, err
	}
	return InitResult{
		Repo:          s.repo,
		DBPath:        s.store.Path(),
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
	AllowRedact  bool        `json:"allow_redact,omitempty"`
	Force        bool        `json:"force,omitempty"`
}

// RecordResult returns the persisted record and any redaction findings applied.
type RecordResult struct {
	Record           memory.Record    `json:"record"`
	RedactedFindings []redact.Finding `json:"redacted_findings,omitempty"`
	InferredPaths    bool             `json:"inferred_paths,omitempty"`
}

// Record validates, runs the secret firewall, anchors to Git HEAD, checks duplicates, and persists.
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

	if !in.Force {
		existing, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{
			Kind:   in.Kind,
			Status: memory.StatusActive,
		})
		if err != nil {
			return RecordResult{}, err
		}
		for _, ex := range existing {
			if strings.EqualFold(strings.TrimSpace(ex.Summary), sumRes.Text) && sameStrings(ex.PathGlobs, paths) {
				return RecordResult{}, fmt.Errorf("duplicate active %s record already exists (%s); pass force=true to override", in.Kind, ex.ID)
			}
		}
	}

	rec := memory.Record{
		RepoID:     s.repo.RepoID,
		Kind:       in.Kind,
		Status:     memory.StatusActive,
		Summary:    sumRes.Text,
		Detail:     detRes.Text,
		CommitSHA:  commitSHA,
		BranchHint: branch,
		PathGlobs:  paths,
		Symbols:    in.Symbols,
		Tags:       in.Tags,
	}

	saved, err := s.store.Insert(ctx, rec)
	if err != nil {
		return RecordResult{}, err
	}

	if strings.TrimSpace(in.SupersedesID) != "" {
		if err := s.store.Supersede(ctx, s.repo.RepoID, strings.TrimSpace(in.SupersedesID), saved.ID); err != nil {
			return RecordResult{}, fmt.Errorf("record saved as %s, but supersede failed: %w", saved.ID, err)
		}
	}

	findings := append([]redact.Finding{}, sumRes.Findings...)
	findings = append(findings, detRes.Findings...)
	return RecordResult{
		Record:           saved,
		RedactedFindings: findings,
		InferredPaths:    inferred,
	}, nil
}

// RecallInput configures context-aware memory retrieval.
type RecallInput struct {
	Paths           []string    `json:"paths,omitempty"`
	Query           string      `json:"query,omitempty"`
	Kind            memory.Kind `json:"kind,omitempty"`
	MaxTokens       int         `json:"max_tokens,omitempty"`
	Limit           int         `json:"limit,omitempty"`
	IncludeInactive bool        `json:"include_inactive,omitempty"`
}

// RecallOutput returns token-budgeted, drift-annotated memories.
type RecallOutput struct {
	RepoID        string                `json:"repo_id"`
	Branch        string                `json:"branch"`
	HeadSHA       string                `json:"head_sha"`
	TargetPaths   []string              `json:"target_paths,omitempty"`
	InferredPaths bool                  `json:"inferred_paths,omitempty"`
	Records       []memory.ScoredRecord `json:"records"`
	UsedTokens    int                   `json:"used_tokens"`
	MaxTokens     int                   `json:"max_tokens"`
	TotalMatched  int                   `json:"total_matched"`
	OmittedCount  int                   `json:"omitted_count"`
}

// Recall fetches ranked memories, annotates live Git drift, adjusts ranking for staleness,
// and packs results within MaxTokens.
func (s *Service) Recall(ctx context.Context, in RecallInput) (RecallOutput, error) {
	s.RefreshGit(ctx)
	maxTokens := in.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	targetPaths := memory.NormalizeList(in.Paths, true)
	inferred := false
	if len(targetPaths) == 0 && strings.TrimSpace(in.Query) == "" {
		changed, _ := gitctx.ChangedFiles(ctx, s.repo.WorktreeRoot)
		if len(changed) == 0 {
			changed = gitctx.RecentCommitFiles(ctx, s.repo.WorktreeRoot, 1)
		}
		if len(changed) > 0 {
			targetPaths = changed
			inferred = true
		}
	}

	rawHits, err := s.store.Search(ctx, s.repo.RepoID, store.SearchOptions{
		Paths:           targetPaths,
		Query:           in.Query,
		Branch:          s.repo.Branch,
		Kind:            in.Kind,
		IncludeInactive: in.IncludeInactive,
	})
	if err != nil {
		return RecallOutput{}, err
	}

	driftCache := make(map[string]memory.DriftInfo)
	for i := range rawHits {
		rec := rawHits[i].Record
		key := rec.CommitSHA + "|" + strings.Join(rec.PathGlobs, ",")
		drift, ok := driftCache[key]
		if !ok {
			drift = gitctx.ComputeDrift(ctx, s.repo.WorktreeRoot, rec.CommitSHA, s.repo.HeadSHA, rec.PathGlobs)
			driftCache[key] = drift
		}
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
	for _, item := range rawHits {
		if in.Limit > 0 && len(packed) >= in.Limit {
			break
		}
		cardTokens := memory.EstimateTokens(FormatRecordCard(item))
		if len(packed) > 0 && usedTokens+cardTokens > maxTokens {
			break
		}
		packed = append(packed, item)
		usedTokens += cardTokens
	}

	return RecallOutput{
		RepoID:        s.repo.RepoID,
		Branch:        s.repo.Branch,
		HeadSHA:       s.repo.HeadSHA,
		TargetPaths:   targetPaths,
		InferredPaths: inferred,
		Records:       packed,
		UsedTokens:    usedTokens,
		MaxTokens:     maxTokens,
		TotalMatched:  totalMatched,
		OmittedCount:  totalMatched - len(packed),
	}, nil
}

// AuditItem captures freshness and branch-merge health of an active record.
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
	MergedDeadEnds int         `json:"merged_dead_ends"`
	AutoArchived   []string    `json:"auto_archived,omitempty"`
	Items          []AuditItem `json:"items"`
}

// Audit inspects every active memory against current Git HEAD.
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
	for _, rec := range active {
		drift := gitctx.ComputeDrift(ctx, s.repo.WorktreeRoot, rec.CommitSHA, s.repo.HeadSHA, rec.PathGlobs)
		merged := rec.Kind == memory.KindDeadEnd && gitctx.BranchMerged(ctx, s.repo.WorktreeRoot, rec.BranchHint, s.repo.Branch, rec.CommitSHA)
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

// Verify confirms a memory is still valid at current HEAD and re-anchors its commit_sha.
func (s *Service) Verify(ctx context.Context, id string) (memory.Record, error) {
	s.RefreshGit(ctx)
	if strings.TrimSpace(s.repo.HeadSHA) == "" {
		return memory.Record{}, errors.New("cannot verify record without a HEAD commit")
	}
	return s.store.Reanchor(ctx, s.repo.RepoID, strings.TrimSpace(id), s.repo.HeadSHA, s.repo.Branch)
}

// Archive archives a record by ID.
func (s *Service) Archive(ctx context.Context, id string) error {
	return s.store.Archive(ctx, s.repo.RepoID, id)
}

// ExportJSONL writes all records for the current repository as newline-delimited JSON,
// re-verifying every record through the secret firewall before emission.
func (s *Service) ExportJSONL(ctx context.Context, w io.Writer) (int, error) {
	recs, err := s.store.List(ctx, s.repo.RepoID, store.ListFilter{})
	if err != nil {
		return 0, err
	}
	// Deterministic oldest-first ordering for clean Git Notes diffs.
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
	return count, nil
}

// ImportStats summarizes an idempotent JSONL import or Git Notes pull.
type ImportStats struct {
	Imported int `json:"imported"`
	Updated  int `json:"updated"`
	Skipped  int `json:"skipped"`
	Rejected int `json:"rejected"`
}

// ImportJSONL imports records from JSONL, enforcing repo scope and secret firewall checks.
func (s *Service) ImportJSONL(ctx context.Context, r io.Reader, allowRedact bool) (ImportStats, error) {
	var stats ImportStats
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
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
		if _, err := s.store.Insert(ctx, rec); err != nil {
			stats.Rejected++
			continue
		}
		stats.Imported++
	}
	if err := scanner.Err(); err != nil {
		return stats, err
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

// SyncNotesPull imports records from all blobs in refs/notes/engram idempotently.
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
		total.Skipped += st.Skipped
		total.Rejected += st.Rejected
	}
	return total, nil
}

// ExtractCommit parses Engram-* trailers from a Git commit message and records them
// anchored to that commit and its modified files.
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
			// Skip duplicate entries idempotently when hook reruns.
			if strings.Contains(err.Error(), "duplicate active") {
				continue
			}
			return created, err
		}
		created = append(created, res.Record)
	}
	return created, nil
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

// FormatRecordCard renders a compact, high-signal Markdown card for an agent or human.
func FormatRecordCard(sr memory.ScoredRecord) string {
	r := sr.Record
	var b strings.Builder
	freshTag := string(sr.Drift.Level)
	if freshTag == "" {
		freshTag = "unknown"
	}
	if sr.Drift.Note != "" {
		freshTag += ": " + sr.Drift.Note
	}
	fmt.Fprintf(&b, "- [%s | %s | %s] %s\n", strings.ToUpper(string(r.Kind)), r.ID, freshTag, r.Summary)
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
	b.WriteByte('\n')
	return b.String()
}

// FormatRecallMarkdown renders the full RecallOutput as concise Markdown for LLM context injection.
func FormatRecallMarkdown(out RecallOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Memory Recall (%d/%d shown, ~%d/%d tokens)\n",
		len(out.Records), out.TotalMatched, out.UsedTokens, out.MaxTokens)
	if len(out.TargetPaths) > 0 {
		src := "explicit"
		if out.InferredPaths {
			src = "auto-detected"
		}
		fmt.Fprintf(&b, "Scope (%s): %s\n", src, strings.Join(out.TargetPaths, ", "))
	}
	if len(out.Records) == 0 {
		b.WriteString("No matching active memories found.\n")
		return b.String()
	}
	b.WriteByte('\n')
	for _, sr := range out.Records {
		b.WriteString(FormatRecordCard(sr))
	}
	if out.OmittedCount > 0 {
		fmt.Fprintf(&b, "\n*(%d lower-ranked record(s) omitted due to token budget)*\n", out.OmittedCount)
	}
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
