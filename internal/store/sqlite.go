package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/bmatcuk/doublestar/v4"
	_ "modernc.org/sqlite"

	"github.com/dorokuma/engram/internal/memory"
)

var ErrNotFound = errors.New("memory record not found")

// Store persists Git-anchored memory records in a pure-Go SQLite WAL database.
type Store struct {
	db   *sql.DB
	path string
}

// ListFilter scopes listing queries within a repository.
type ListFilter struct {
	Kind   memory.Kind
	Status memory.Status
	Branch string
	Limit  int
}

// SearchOptions configures hybrid path + lexical + branch recall ranking.
type SearchOptions struct {
	Paths           []string
	Query           string
	Branch          string
	Kind            memory.Kind
	IncludeInactive bool
	Limit           int
}

// Open opens or initializes the SQLite database at dbPath with private permissions (0700 dir / 0600 db).
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("database path must not be empty")
	}
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod store dir: %w", err)
	}

	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single writer pool avoids SQLITE_BUSY contention inside one process while WAL supports cross-process readers.
	db.SetMaxOpenConns(1)

	s := &Store{db: db, path: dbPath}
	if err := s.initSchemaLocked(filepath.Join(dir, ".init.lock")); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := os.Chmod(dbPath, 0o600); err != nil && !os.IsNotExist(err) {
		_ = db.Close()
		return nil, fmt.Errorf("chmod sqlite db: %w", err)
	}
	return s, nil
}

// Path returns the filesystem path of the SQLite database.
func (s *Store) Path() string {
	return s.path
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchemaLocked(lockPath string) error {
	// Fast read-only check: if schema_version is already '1', skip DDL & WAL transition completely.
	var ver string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&ver); err == nil && ver == "1" {
		return nil
	}

	unlock, err := acquireInitLock(lockPath)
	if err != nil {
		return fmt.Errorf("acquire init lock: %w", err)
	}
	defer unlock()

	// Re-check under exclusive cross-process lock.
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&ver); err == nil && ver == "1" {
		return nil
	}

	return s.initSchema()
}

func (s *Store) initSchema() error {
	stmts := []string{
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA synchronous = NORMAL;`,
		`CREATE TABLE IF NOT EXISTS schema_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS records (
			id TEXT PRIMARY KEY,
			repo_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			status TEXT NOT NULL,
			summary TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			commit_sha TEXT NOT NULL DEFAULT '',
			branch_hint TEXT NOT NULL DEFAULT '',
			path_globs_json TEXT NOT NULL,
			symbols_json TEXT NOT NULL DEFAULT '[]',
			tags_json TEXT NOT NULL DEFAULT '[]',
			superseded_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_records_repo_status ON records(repo_id, status, kind);`,
		`CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
			id UNINDEXED,
			repo_id UNINDEXED,
			summary,
			detail,
			paths,
			symbols,
			tags,
			tokenize = 'unicode61'
		);`,
		`INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');`,
	}
	for _, stmt := range stmts {
		if err := execWithBusyRetry(func() error {
			_, err := s.db.Exec(stmt)
			return err
		}); err != nil {
			return fmt.Errorf("init schema (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func isBusyError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

func execWithBusyRetry(fn func() error) error {
	var err error
	delay := 15 * time.Millisecond
	for attempt := 0; attempt < 12; attempt++ {
		err = fn()
		if !isBusyError(err) {
			return err
		}
		time.Sleep(delay)
		if delay < 200*time.Millisecond {
			delay += 20 * time.Millisecond
		}
	}
	return err
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func newID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "mem_" + hex.EncodeToString(b[:]), nil
}

// Insert validates and stores a new memory record atomically in records and records_fts.
func (s *Store) Insert(ctx context.Context, rec memory.Record) (memory.Record, error) {
	if strings.TrimSpace(rec.RepoID) == "" {
		return memory.Record{}, errors.New("repo_id must not be empty")
	}
	rec.PathGlobs = memory.NormalizeList(rec.PathGlobs, true)
	rec.Symbols = memory.NormalizeList(rec.Symbols, false)
	rec.Tags = memory.NormalizeList(rec.Tags, false)
	if rec.Status == "" {
		rec.Status = memory.StatusActive
	}
	if err := rec.Validate(); err != nil {
		return memory.Record{}, err
	}
	if strings.TrimSpace(rec.ID) == "" {
		id, err := newID()
		if err != nil {
			return memory.Record{}, fmt.Errorf("generate id: %w", err)
		}
		rec.ID = id
	}
	now := time.Now().UTC().Truncate(time.Second)
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.CreatedAt
	} else {
		rec.UpdatedAt = rec.UpdatedAt.UTC()
	}

	pathsJSON, err := json.Marshal(rec.PathGlobs)
	if err != nil {
		return memory.Record{}, err
	}
	symbolsJSON, err := json.Marshal(nonNilSlice(rec.Symbols))
	if err != nil {
		return memory.Record{}, err
	}
	tagsJSON, err := json.Marshal(nonNilSlice(rec.Tags))
	if err != nil {
		return memory.Record{}, err
	}

	if err := execWithBusyRetry(func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO records (
				id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
				path_globs_json, symbols_json, tags_json, superseded_by, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.RepoID, string(rec.Kind), string(rec.Status), rec.Summary, rec.Detail,
			rec.CommitSHA, rec.BranchHint, string(pathsJSON), string(symbolsJSON), string(tagsJSON),
			rec.SupersededBy, rec.CreatedAt.Format(time.RFC3339), rec.UpdatedAt.Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("insert record: %w", err)
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO records_fts (id, repo_id, summary, detail, paths, symbols, tags)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.RepoID, rec.Summary, rec.Detail,
			strings.Join(rec.PathGlobs, " "),
			strings.Join(rec.Symbols, " "),
			strings.Join(rec.Tags, " "),
		); err != nil {
			return fmt.Errorf("insert fts: %w", err)
		}

		return tx.Commit()
	}); err != nil {
		return memory.Record{}, err
	}
	return rec, nil
}

// Get retrieves a single record scoped strictly to repoID.
func (s *Store) Get(ctx context.Context, repoID, id string) (memory.Record, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
		       path_globs_json, symbols_json, tags_json, superseded_by, created_at, updated_at
		FROM records
		WHERE repo_id = ? AND id = ?`, repoID, id)
	rec, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return memory.Record{}, ErrNotFound
	}
	return rec, err
}

// List returns records strictly within repoID ordered newest first.
func (s *Store) List(ctx context.Context, repoID string, f ListFilter) ([]memory.Record, error) {
	var where []string
	var args []any
	where = append(where, "repo_id = ?")
	args = append(args, repoID)
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, string(f.Status))
	}
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, string(f.Kind))
	}
	if f.Branch != "" {
		where = append(where, "branch_hint = ?")
		args = append(args, f.Branch)
	}
	q := `SELECT id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
	             path_globs_json, symbols_json, tags_json, superseded_by, created_at, updated_at
	      FROM records WHERE ` + strings.Join(where, " AND ") + ` ORDER BY created_at DESC, id DESC`
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []memory.Record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Supersede marks oldID as superseded by newID inside repoID.
func (s *Store) Supersede(ctx context.Context, repoID, oldID, newID string) error {
	if oldID == newID {
		return errors.New("a record cannot supersede itself")
	}
	if _, err := s.Get(ctx, repoID, oldID); err != nil {
		return fmt.Errorf("old record %s: %w", oldID, err)
	}
	if newID != "" {
		if _, err := s.Get(ctx, repoID, newID); err != nil {
			return fmt.Errorf("replacement record %s: %w", newID, err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE records SET status = ?, superseded_by = ?, updated_at = ?
		WHERE repo_id = ? AND id = ?`,
		string(memory.StatusSuperseded), newID, now, repoID, oldID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Archive transitions a record to archived status inside repoID.
func (s *Store) Archive(ctx context.Context, repoID, id string) error {
	now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE records SET status = ?, updated_at = ?
		WHERE repo_id = ? AND id = ?`,
		string(memory.StatusArchived), now, repoID, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MigrateRepoID atomically moves records from oldRepoID to newRepoID (used when an unborn
// repository receives its initial root commit and upgrades from path-based to root-SHA identity).
func (s *Store) MigrateRepoID(ctx context.Context, oldRepoID, newRepoID string) (int64, error) {
	if oldRepoID == "" || newRepoID == "" || oldRepoID == newRepoID {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE records SET repo_id = ? WHERE repo_id = ?`, newRepoID, oldRepoID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE records_fts SET repo_id = ? WHERE repo_id = ?`, newRepoID, oldRepoID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// Reanchor updates a record's commit_sha, branch_hint, and updated_at after manual or agent verification.
func (s *Store) Reanchor(ctx context.Context, repoID, id, commitSHA, branchHint string) (memory.Record, error) {
	now := time.Now().UTC().Truncate(time.Second)
	var res sql.Result
	err := execWithBusyRetry(func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
		UPDATE records
		SET commit_sha = ?, branch_hint = CASE WHEN ? <> '' THEN ? ELSE branch_hint END, updated_at = ?
		WHERE repo_id = ? AND id = ?`,
			commitSHA, branchHint, branchHint, now.Format(time.RFC3339), repoID, id)
		return e
	})
	if err != nil {
		return memory.Record{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return memory.Record{}, ErrNotFound
	}
	return s.Get(ctx, repoID, id)
}

// MergeLifecycle applies last-write-wins lifecycle updates (status, superseded_by, commit_sha, branch_hint)
// when an imported record has a strictly newer UpdatedAt timestamp than the local copy.
func (s *Store) MergeLifecycle(ctx context.Context, repoID string, incoming memory.Record) (bool, error) {
	existing, err := s.Get(ctx, repoID, incoming.ID)
	if err != nil {
		return false, err
	}
	if !incoming.UpdatedAt.After(existing.UpdatedAt) {
		return false, nil
	}
	status := incoming.Status
	if !status.Valid() {
		status = existing.Status
	}
	commitSHA := incoming.CommitSHA
	if strings.TrimSpace(commitSHA) == "" {
		commitSHA = existing.CommitSHA
	}
	branchHint := incoming.BranchHint
	if strings.TrimSpace(branchHint) == "" {
		branchHint = existing.BranchHint
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE records
		SET status = ?, superseded_by = ?, commit_sha = ?, branch_hint = ?, updated_at = ?
		WHERE repo_id = ? AND id = ?`,
		string(status), incoming.SupersededBy, commitSHA, branchHint,
		incoming.UpdatedAt.UTC().Format(time.RFC3339), repoID, incoming.ID)
	if err != nil {
		return false, err
	}
	return true, nil
}

// Search retrieves and ranks records within repoID using path glob specificity, FTS5 BM25,
// CJK/substring lexical overlap, kind weights, and branch scoping.
func (s *Store) Search(ctx context.Context, repoID string, opts SearchOptions) ([]memory.ScoredRecord, error) {
	statusFilter := memory.StatusActive
	if opts.IncludeInactive {
		statusFilter = ""
	}
	candidates, err := s.List(ctx, repoID, ListFilter{
		Kind:   opts.Kind,
		Status: statusFilter,
	})
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	targetPaths := memory.NormalizeList(opts.Paths, true)
	query := strings.TrimSpace(opts.Query)
	ftsScores := s.queryFTS(ctx, repoID, query)
	queryTerms := extractQueryTerms(query)

	var scored []memory.ScoredRecord
	for _, rec := range candidates {
		pathScore, matchedPaths := scorePathMatch(rec.PathGlobs, targetPaths)
		lexScore := scoreLexical(rec, query, queryTerms, ftsScores[rec.ID])

		// Filter irrelevant records when callers explicitly specify paths and/or a query.
		if len(targetPaths) > 0 && query == "" && pathScore == 0 {
			continue
		}
		if query != "" && len(targetPaths) == 0 && lexScore == 0 {
			continue
		}
		if query != "" && len(targetPaths) > 0 && pathScore == 0 && lexScore == 0 {
			continue
		}

		total := pathScore + lexScore + kindWeight(rec.Kind, rec.BranchHint, opts.Branch)
		// Small deterministic recency tie-breaker (0..0.35).
		ageDays := math.Max(0, time.Since(rec.CreatedAt).Hours()/24.0)
		total += 0.35 / (1.0 + ageDays/30.0)

		scored = append(scored, memory.ScoredRecord{
			Record:       rec,
			Score:        math.Round(total*1000) / 1000,
			MatchedPaths: matchedPaths,
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		if !scored[i].Record.CreatedAt.Equal(scored[j].Record.CreatedAt) {
			return scored[i].Record.CreatedAt.After(scored[j].Record.CreatedAt)
		}
		return scored[i].Record.ID > scored[j].Record.ID
	})

	if opts.Limit > 0 && len(scored) > opts.Limit {
		scored = scored[:opts.Limit]
	}
	return scored, nil
}

func (s *Store) queryFTS(ctx context.Context, repoID, query string) map[string]float64 {
	out := make(map[string]float64)
	ftsExpr := buildFTSQuery(query)
	if ftsExpr == "" {
		return out
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, bm25(records_fts, 4.0, 1.5, 2.0, 2.5, 1.5) AS rank
		FROM records_fts
		WHERE repo_id = ? AND records_fts MATCH ?`, repoID, ftsExpr)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var rank float64
		if err := rows.Scan(&id, &rank); err != nil {
			continue
		}
		// SQLite bm25 returns more negative values for stronger matches.
		mag := math.Abs(rank)
		out[id] = 3.0 + math.Min(4.0, 4.0/(1.0+mag))
	}
	return out
}

func buildFTSQuery(query string) string {
	terms := extractASCIITokens(query)
	if len(terms) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(terms))
	for _, t := range terms {
		quoted = append(quoted, `"`+strings.ReplaceAll(t, `"`, `""`)+`"*`)
	}
	return strings.Join(quoted, " OR ")
}

func extractASCIITokens(q string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			out = append(out, strings.ToLower(cur.String()))
		}
		cur.Reset()
	}
	for _, r := range q {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return memory.NormalizeList(out, false)
}

func extractQueryTerms(q string) []string {
	q = strings.TrimSpace(strings.ToLower(q))
	if q == "" {
		return nil
	}
	terms := extractASCIITokens(q)
	// Extract contiguous non-ASCII (e.g. CJK) phrases and bigrams for strong recall without external tokenizers.
	var run []rune
	flushRun := func() {
		if len(run) == 0 {
			return
		}
		terms = append(terms, string(run))
		if len(run) > 2 {
			for i := 0; i < len(run)-1; i++ {
				terms = append(terms, string(run[i:i+2]))
			}
		}
		run = run[:0]
	}
	for _, r := range q {
		if r >= 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			run = append(run, r)
		} else {
			flushRun()
		}
	}
	flushRun()
	return memory.NormalizeList(terms, false)
}

func scorePathMatch(globs, targetPaths []string) (float64, []string) {
	if len(targetPaths) == 0 {
		return 0, nil
	}
	best := 0.0
	var matched []string
	seen := make(map[string]struct{})
	for _, tp := range targetPaths {
		for _, g := range globs {
			ok, specificity := matchGlobOrPrefix(g, tp)
			if !ok {
				continue
			}
			if specificity > best {
				best = specificity
			}
			if _, dup := seen[tp]; !dup {
				seen[tp] = struct{}{}
				matched = append(matched, tp)
			}
		}
	}
	if len(matched) > 1 {
		best += math.Min(1.5, float64(len(matched)-1)*0.4)
	}
	return best, matched
}

func matchGlobOrPrefix(glob, target string) (bool, float64) {
	if glob == target {
		return true, 6.0
	}
	if glob == "**" || glob == "*" {
		return true, 0.8
	}
	// Directory prefix anchor like "internal/store" matches "internal/store/sqlite.go".
	if !strings.ContainsAny(glob, "*?[") {
		if strings.HasPrefix(target, glob+"/") {
			depth := strings.Count(glob, "/") + 1
			return true, 3.0 + math.Min(2.0, float64(depth)*0.5)
		}
		return false, 0
	}
	ok, err := doublestar.Match(glob, target)
	if err != nil || !ok {
		return false, 0
	}
	staticPrefix := strings.Split(glob, "*")[0]
	depth := strings.Count(strings.Trim(staticPrefix, "/"), "/")
	if staticPrefix == "" {
		return true, 1.5
	}
	return true, 3.5 + math.Min(2.0, float64(depth)*0.5)
}

func scoreLexical(rec memory.Record, rawQuery string, terms []string, fts float64) float64 {
	if rawQuery == "" {
		return 0
	}
	score := fts
	haySummary := strings.ToLower(rec.Summary)
	hayDetail := strings.ToLower(rec.Detail)
	haySym := strings.ToLower(strings.Join(rec.Symbols, " "))
	hayTag := strings.ToLower(strings.Join(rec.Tags, " "))
	lowQ := strings.ToLower(rawQuery)

	if strings.Contains(haySummary, lowQ) {
		score += 3.0
	} else if strings.Contains(hayDetail, lowQ) {
		score += 1.5
	}

	hits := 0
	for _, t := range terms {
		matched := false
		if strings.Contains(haySym, t) || strings.Contains(hayTag, t) {
			score += 1.2
			matched = true
		}
		if strings.Contains(haySummary, t) {
			score += 0.9
			matched = true
		} else if strings.Contains(hayDetail, t) {
			score += 0.4
			matched = true
		}
		if matched {
			hits++
		}
	}
	if len(terms) > 0 && hits == len(terms) {
		score += 1.0
	}
	return score
}

func kindWeight(k memory.Kind, recBranch, curBranch string) float64 {
	switch k {
	case memory.KindInvariant:
		return 1.0
	case memory.KindPitfall:
		return 0.9
	case memory.KindDecision:
		return 0.7
	case memory.KindDeadEnd:
		if curBranch != "" && recBranch != "" {
			if recBranch == curBranch {
				return 1.2
			}
			return -1.2
		}
		return 0.4
	default:
		return 0
	}
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(rs rowScanner) (memory.Record, error) {
	var rec memory.Record
	var kind, status, pathsJSON, symbolsJSON, tagsJSON, createdStr, updatedStr string
	err := rs.Scan(
		&rec.ID, &rec.RepoID, &kind, &status, &rec.Summary, &rec.Detail,
		&rec.CommitSHA, &rec.BranchHint, &pathsJSON, &symbolsJSON, &tagsJSON,
		&rec.SupersededBy, &createdStr, &updatedStr,
	)
	if err != nil {
		return memory.Record{}, err
	}
	rec.Kind = memory.Kind(kind)
	rec.Status = memory.Status(status)
	_ = json.Unmarshal([]byte(pathsJSON), &rec.PathGlobs)
	_ = json.Unmarshal([]byte(symbolsJSON), &rec.Symbols)
	_ = json.Unmarshal([]byte(tagsJSON), &rec.Tags)
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return rec, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
