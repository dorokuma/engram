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

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/memory"
)

const currentSchemaVersion = "2"

var ErrNotFound = errors.New("memory record not found")

// Store persists Git-anchored bi-temporal memory records, graph edges, and dense vectors
// in a pure-Go SQLite WAL database.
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

// SearchOptions configures 4-channel RRF hybrid retrieval (path/symbol + FTS5/CJK + vector + graph).
type SearchOptions struct {
	Paths           []string
	Symbols         []string
	Query           string
	QueryVector     []float32
	VectorModel     string
	Branch          string
	Kind            memory.Kind
	AsOf            time.Time
	IncludeInactive bool
	IncludeGraph    bool
	Limit           int
}

// TimelineOptions configures chronological window retrieval.
type TimelineOptions struct {
	AnchorID string
	Before   int
	After    int
	Branch   string
	Kind     memory.Kind
	Since    time.Time
	Until    time.Time
	Limit    int
}

// IntegrityReport captures low-level SQLite and index health diagnostics for `doctor`.
type IntegrityReport struct {
	SQLiteIntegrityOK bool   `json:"sqlite_integrity_ok"`
	IntegrityMessage  string `json:"integrity_message"`
	SchemaVersion     string `json:"schema_version"`
	DirModeOK         bool   `json:"dir_mode_ok"`
	FileModeOK        bool   `json:"file_mode_ok"`
	RecordCount       int    `json:"record_count"`
	FTSCount          int    `json:"fts_count"`
	FTSInSync         bool   `json:"fts_in_sync"`
	EdgeCount         int    `json:"edge_count"`
	OrphanEdgeCount   int    `json:"orphan_edge_count"`
	VectorCount       int    `json:"vector_count"`
}

// Open opens or initializes the SQLite database at dbPath with private permissions (0700 dir / 0600 db)
// and transparently migrates schema v1 -> v2 under a cross-process initialization lock.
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
	var ver string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&ver); err == nil && ver == currentSchemaVersion {
		return nil
	}

	unlock, err := acquireInitLock(lockPath)
	if err != nil {
		return fmt.Errorf("acquire init lock: %w", err)
	}
	defer unlock()

	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&ver); err == nil && ver == currentSchemaVersion {
		return nil
	}

	return s.initAndMigrateSchema()
}

func (s *Store) initAndMigrateSchema() error {
	baseStmts := []string{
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
			symbol_anchors_json TEXT NOT NULL DEFAULT '[]',
			tags_json TEXT NOT NULL DEFAULT '[]',
			superseded_by TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 1.0,
			access_count INTEGER NOT NULL DEFAULT 0,
			last_recalled_at TEXT NOT NULL DEFAULT '',
			valid_from TEXT NOT NULL DEFAULT '',
			valid_to TEXT NOT NULL DEFAULT '',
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
		`CREATE TABLE IF NOT EXISTS record_edges (
			id TEXT PRIMARY KEY,
			repo_id TEXT NOT NULL,
			from_id TEXT NOT NULL,
			to_id TEXT NOT NULL,
			relation TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			valid_from TEXT NOT NULL,
			valid_to TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			UNIQUE(repo_id, from_id, to_id, relation)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_edges_repo_from ON record_edges(repo_id, from_id);`,
		`CREATE INDEX IF NOT EXISTS idx_edges_repo_to ON record_edges(repo_id, to_id);`,
		`CREATE TABLE IF NOT EXISTS record_vectors (
			record_id TEXT PRIMARY KEY,
			repo_id TEXT NOT NULL,
			model TEXT NOT NULL,
			dims INTEGER NOT NULL,
			vector BLOB NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vectors_repo_model ON record_vectors(repo_id, model);`,
	}
	for _, stmt := range baseStmts {
		if err := execWithBusyRetry(func() error {
			_, err := s.db.Exec(stmt)
			return err
		}); err != nil {
			return fmt.Errorf("init schema (%s): %w", firstLine(stmt), err)
		}
	}

	// Safely add v2 columns if upgrading an existing v1 database.
	cols, err := s.tableColumns("records")
	if err != nil {
		return fmt.Errorf("inspect records columns: %w", err)
	}
	migrations := []struct {
		col string
		ddl string
	}{
		{"symbol_anchors_json", `ALTER TABLE records ADD COLUMN symbol_anchors_json TEXT NOT NULL DEFAULT '[]'`},
		{"confidence", `ALTER TABLE records ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0`},
		{"access_count", `ALTER TABLE records ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0`},
		{"last_recalled_at", `ALTER TABLE records ADD COLUMN last_recalled_at TEXT NOT NULL DEFAULT ''`},
		{"valid_from", `ALTER TABLE records ADD COLUMN valid_from TEXT NOT NULL DEFAULT ''`},
		{"valid_to", `ALTER TABLE records ADD COLUMN valid_to TEXT NOT NULL DEFAULT ''`},
	}
	for _, m := range migrations {
		if cols[m.col] {
			continue
		}
		if err := execWithBusyRetry(func() error {
			_, err := s.db.Exec(m.ddl)
			return err
		}); err != nil {
			return fmt.Errorf("migrate column %s: %w", m.col, err)
		}
	}

	// Backfill valid_from/valid_to and legacy superseded_by links into record_edges.
	backfills := []string{
		`UPDATE records SET valid_from = created_at WHERE valid_from = ''`,
		`UPDATE records SET valid_to = updated_at WHERE status IN ('superseded', 'archived') AND valid_to = ''`,
		`INSERT OR IGNORE INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
		 SELECT 'edg_' || substr(hex(randomblob(6)), 1, 12), repo_id, superseded_by, id, 'supersedes', 'migrated from v1', updated_at, '', updated_at
		 FROM records
		 WHERE superseded_by <> ''`,
		`INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '` + currentSchemaVersion + `')`,
	}
	for _, stmt := range backfills {
		if err := execWithBusyRetry(func() error {
			_, err := s.db.Exec(stmt)
			return err
		}); err != nil {
			return fmt.Errorf("backfill schema v2 (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func (s *Store) tableColumns(table string) (map[string]bool, error) {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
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

func newPrefixedID(prefix string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

const selectRecordCols = `
	id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
	path_globs_json, symbols_json, symbol_anchors_json, tags_json, superseded_by,
	confidence, access_count, last_recalled_at, valid_from, valid_to, created_at, updated_at`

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
	if rec.Confidence <= 0 {
		rec.Confidence = 1.0
	}
	if err := rec.Validate(); err != nil {
		return memory.Record{}, err
	}
	if strings.TrimSpace(rec.ID) == "" {
		id, err := newPrefixedID("mem_")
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
	if rec.ValidFrom.IsZero() {
		rec.ValidFrom = rec.CreatedAt
	} else {
		rec.ValidFrom = rec.ValidFrom.UTC()
	}

	pathsJSON, err := json.Marshal(rec.PathGlobs)
	if err != nil {
		return memory.Record{}, err
	}
	symbolsJSON, err := json.Marshal(nonNilSlice(rec.Symbols))
	if err != nil {
		return memory.Record{}, err
	}
	anchors := rec.SymbolAnchors
	if anchors == nil {
		anchors = []memory.SymbolAnchor{}
	}
	anchorsJSON, err := json.Marshal(anchors)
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
				path_globs_json, symbols_json, symbol_anchors_json, tags_json, superseded_by,
				confidence, access_count, last_recalled_at, valid_from, valid_to, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.RepoID, string(rec.Kind), string(rec.Status), rec.Summary, rec.Detail,
			rec.CommitSHA, rec.BranchHint, string(pathsJSON), string(symbolsJSON), string(anchorsJSON),
			string(tagsJSON), rec.SupersededBy, rec.Confidence, rec.AccessCount,
			formatTimeOpt(rec.LastRecalledAt), formatTimeOpt(rec.ValidFrom), formatTimeOpt(rec.ValidTo),
			rec.CreatedAt.Format(time.RFC3339), rec.UpdatedAt.Format(time.RFC3339),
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
	row := s.db.QueryRowContext(ctx, `SELECT `+selectRecordCols+` FROM records WHERE repo_id = ? AND id = ?`, repoID, id)
	rec, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return memory.Record{}, ErrNotFound
	}
	return rec, err
}

// BatchGet retrieves multiple records by ID within repoID preserving input order and skipping missing IDs.
func (s *Store) BatchGet(ctx context.Context, repoID string, ids []string) ([]memory.Record, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]memory.Record, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		rec, err := s.Get(ctx, repoID, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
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
	q := `SELECT ` + selectRecordCols + ` FROM records WHERE ` + strings.Join(where, " AND ") + ` ORDER BY created_at DESC, id DESC`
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

// Supersede marks oldID as superseded by newID inside repoID, closes oldID.valid_to,
// and records a typed 'supersedes' edge from newID -> oldID.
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
	now := time.Now().UTC().Truncate(time.Second)
	nowStr := now.Format(time.RFC3339)

	var affected int64
	if err := execWithBusyRetry(func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		res, err := tx.ExecContext(ctx, `
			UPDATE records SET status = ?, superseded_by = ?, valid_to = ?, updated_at = ?
			WHERE repo_id = ? AND id = ?`,
			string(memory.StatusSuperseded), newID, nowStr, nowStr, repoID, oldID)
		if err != nil {
			return err
		}
		affected, _ = res.RowsAffected()
		if affected == 0 {
			return ErrNotFound
		}
		if newID != "" {
			eid, err := newPrefixedID("edg_")
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
				VALUES (?, ?, ?, ?, ?, '', ?, '', ?)`,
				eid, repoID, newID, oldID, string(memory.RelSupersedes), nowStr, nowStr)
			if err != nil {
				return err
			}
		}
		return tx.Commit()
	}); err != nil {
		return err
	}
	return nil
}

// Archive transitions a record to archived status inside repoID and closes valid_to.
func (s *Store) Archive(ctx context.Context, repoID, id string) error {
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	var res sql.Result
	err := execWithBusyRetry(func() error {
		var e error
		res, e = s.db.ExecContext(ctx, `
			UPDATE records SET status = ?, valid_to = CASE WHEN valid_to = '' THEN ? ELSE valid_to END, updated_at = ?
			WHERE repo_id = ? AND id = ?`,
			string(memory.StatusArchived), nowStr, nowStr, repoID, id)
		return e
	})
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MigrateRepoID atomically moves records, FTS entries, edges, and vectors from oldRepoID to newRepoID.
func (s *Store) MigrateRepoID(ctx context.Context, oldRepoID, newRepoID string) (int64, error) {
	if oldRepoID == "" || newRepoID == "" || oldRepoID == newRepoID {
		return 0, nil
	}
	var moved int64
	if err := execWithBusyRetry(func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		res, err := tx.ExecContext(ctx, `UPDATE records SET repo_id = ? WHERE repo_id = ?`, newRepoID, oldRepoID)
		if err != nil {
			return err
		}
		moved, _ = res.RowsAffected()
		if moved > 0 {
			for _, q := range []string{
				`UPDATE records_fts SET repo_id = ? WHERE repo_id = ?`,
				`UPDATE record_edges SET repo_id = ? WHERE repo_id = ?`,
				`UPDATE record_vectors SET repo_id = ? WHERE repo_id = ?`,
			} {
				if _, err := tx.ExecContext(ctx, q, newRepoID, oldRepoID); err != nil {
					return err
				}
			}
		}
		return tx.Commit()
	}); err != nil {
		return 0, err
	}
	return moved, nil
}

// Reanchor updates a record's commit_sha, branch_hint, symbol anchors, confidence=1.0, and updated_at.
func (s *Store) Reanchor(ctx context.Context, repoID, id, commitSHA, branchHint string, anchors []memory.SymbolAnchor) (memory.Record, error) {
	now := time.Now().UTC().Truncate(time.Second)
	var anchorsArg string
	hasAnchors := anchors != nil
	if hasAnchors {
		raw, err := json.Marshal(anchors)
		if err != nil {
			return memory.Record{}, err
		}
		anchorsArg = string(raw)
	}
	var res sql.Result
	err := execWithBusyRetry(func() error {
		var e error
		if hasAnchors {
			res, e = s.db.ExecContext(ctx, `
				UPDATE records
				SET commit_sha = ?, branch_hint = CASE WHEN ? <> '' THEN ? ELSE branch_hint END,
				    symbol_anchors_json = ?, confidence = 1.0, updated_at = ?
				WHERE repo_id = ? AND id = ?`,
				commitSHA, branchHint, branchHint, anchorsArg, now.Format(time.RFC3339), repoID, id)
		} else {
			res, e = s.db.ExecContext(ctx, `
				UPDATE records
				SET commit_sha = ?, branch_hint = CASE WHEN ? <> '' THEN ? ELSE branch_hint END,
				    confidence = 1.0, updated_at = ?
				WHERE repo_id = ? AND id = ?`,
				commitSHA, branchHint, branchHint, now.Format(time.RFC3339), repoID, id)
		}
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

// RecordAccess increments access_count and updates last_recalled_at for recalled record IDs.
func (s *Store) RecordAccess(ctx context.Context, repoID string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	return execWithBusyRetry(func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `
				UPDATE records SET access_count = access_count + 1, last_recalled_at = ?
				WHERE repo_id = ? AND id = ?`, nowStr, repoID, id); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// MergeLifecycle applies last-write-wins lifecycle updates when incoming.UpdatedAt > existing.UpdatedAt.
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
	validTo := formatTimeOpt(incoming.ValidTo)
	if validTo == "" && (status == memory.StatusArchived || status == memory.StatusSuperseded) {
		validTo = incoming.UpdatedAt.UTC().Format(time.RFC3339)
	}
	err = execWithBusyRetry(func() error {
		_, e := s.db.ExecContext(ctx, `
			UPDATE records
			SET status = ?, superseded_by = ?, commit_sha = ?, branch_hint = ?, valid_to = ?, updated_at = ?
			WHERE repo_id = ? AND id = ?`,
			string(status), incoming.SupersededBy, commitSHA, branchHint, validTo,
			incoming.UpdatedAt.UTC().Format(time.RFC3339), repoID, incoming.ID)
		return e
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// AddEdge persists a typed directed bi-temporal relationship between two existing records in repoID.
func (s *Store) AddEdge(ctx context.Context, e memory.Edge) (memory.Edge, error) {
	if strings.TrimSpace(e.RepoID) == "" {
		return memory.Edge{}, errors.New("repo_id is required")
	}
	if !e.Relation.Valid() {
		return memory.Edge{}, errors.New("invalid edge relation (supersedes|relates_to|depends_on|contradicts|derived_from)")
	}
	if e.FromID == "" || e.ToID == "" || e.FromID == e.ToID {
		return memory.Edge{}, errors.New("edge requires two distinct non-empty record IDs")
	}
	if _, err := s.Get(ctx, e.RepoID, e.FromID); err != nil {
		return memory.Edge{}, fmt.Errorf("from_id %s: %w", e.FromID, err)
	}
	if _, err := s.Get(ctx, e.RepoID, e.ToID); err != nil {
		return memory.Edge{}, fmt.Errorf("to_id %s: %w", e.ToID, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if e.ID == "" {
		id, err := newPrefixedID("edg_")
		if err != nil {
			return memory.Edge{}, err
		}
		e.ID = id
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.ValidFrom.IsZero() {
		e.ValidFrom = e.CreatedAt
	}

	err := execWithBusyRetry(func() error {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repo_id, from_id, to_id, relation) DO UPDATE SET
				note = CASE WHEN excluded.note <> '' THEN excluded.note ELSE record_edges.note END,
				valid_to = ''`,
			e.ID, e.RepoID, e.FromID, e.ToID, string(e.Relation), e.Note,
			e.ValidFrom.UTC().Format(time.RFC3339), formatTimeOpt(e.ValidTo), e.CreatedAt.UTC().Format(time.RFC3339))
		return err
	})
	if err != nil {
		return memory.Edge{}, err
	}
	return e, nil
}

// EdgesFor returns all outgoing and incoming edges touching record id inside repoID.
func (s *Store) EdgesFor(ctx context.Context, repoID, id string, includeInvalidated bool) ([]memory.Edge, error) {
	q := `SELECT id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
	      FROM record_edges WHERE repo_id = ? AND (from_id = ? OR to_id = ?)`
	if !includeInvalidated {
		q += ` AND valid_to = ''`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, repoID, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEdges(rows)
}

// ListEdges returns all edges belonging to repoID.
func (s *Store) ListEdges(ctx context.Context, repoID string) ([]memory.Edge, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
		FROM record_edges WHERE repo_id = ? ORDER BY created_at ASC`, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEdges(rows)
}

// GraphNeighborhood performs bounded BFS around rootID returning connected nodes and edges.
func (s *Store) GraphNeighborhood(ctx context.Context, repoID, rootID string, maxDepth int) ([]memory.Record, []memory.Edge, error) {
	if maxDepth <= 0 {
		maxDepth = 1
	}
	if maxDepth > 3 {
		maxDepth = 3
	}
	rootRec, err := s.Get(ctx, repoID, rootID)
	if err != nil {
		return nil, nil, err
	}
	visited := map[string]bool{rootID: true}
	nodes := []memory.Record{rootRec}
	edgeSeen := make(map[string]bool)
	var edges []memory.Edge

	frontier := []string{rootID}
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, cur := range frontier {
			es, err := s.EdgesFor(ctx, repoID, cur, false)
			if err != nil {
				return nil, nil, err
			}
			for _, e := range es {
				if !edgeSeen[e.ID] {
					edgeSeen[e.ID] = true
					edges = append(edges, e)
				}
				neighbor := e.ToID
				if neighbor == cur {
					neighbor = e.FromID
				}
				if !visited[neighbor] {
					visited[neighbor] = true
					if rec, err := s.Get(ctx, repoID, neighbor); err == nil {
						nodes = append(nodes, rec)
						next = append(next, neighbor)
					}
				}
			}
		}
		frontier = next
	}
	return nodes, edges, nil
}

// Timeline returns a chronological sequence of records around AnchorID or within a time/branch window.
func (s *Store) Timeline(ctx context.Context, repoID string, opts TimelineOptions) ([]memory.Record, error) {
	all, err := s.List(ctx, repoID, ListFilter{
		Kind:   opts.Kind,
		Branch: opts.Branch,
	})
	if err != nil {
		return nil, err
	}
	// Sort chronologically oldest -> newest.
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})

	if opts.AnchorID != "" {
		idx := -1
		for i, r := range all {
			if r.ID == opts.AnchorID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, ErrNotFound
		}
		before := opts.Before
		if before <= 0 {
			before = 3
		}
		after := opts.After
		if after <= 0 {
			after = 3
		}
		start := idx - before
		if start < 0 {
			start = 0
		}
		end := idx + after + 1
		if end > len(all) {
			end = len(all)
		}
		return all[start:end], nil
	}

	var filtered []memory.Record
	for _, r := range all {
		if !opts.Since.IsZero() && r.CreatedAt.Before(opts.Since) {
			continue
		}
		if !opts.Until.IsZero() && r.CreatedAt.After(opts.Until) {
			continue
		}
		filtered = append(filtered, r)
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if len(filtered) > limit {
		// Return the most recent `limit` chronological items.
		filtered = filtered[len(filtered)-limit:]
	}
	return filtered, nil
}

// PutVector stores a packed L2-normalized dense vector for recordID.
func (s *Store) PutVector(ctx context.Context, repoID, recordID, model string, vec []float32) error {
	if len(vec) == 0 || model == "" {
		return nil
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	blob := embed.PackFloat32(vec)
	return execWithBusyRetry(func() error {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO record_vectors (record_id, repo_id, model, dims, vector, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(record_id) DO UPDATE SET
				repo_id = excluded.repo_id,
				model = excluded.model,
				dims = excluded.dims,
				vector = excluded.vector,
				updated_at = excluded.updated_at`,
			recordID, repoID, model, len(vec), blob, nowStr)
		return err
	})
}

// ListVectors loads all stored vectors for repoID matching model.
func (s *Store) ListVectors(ctx context.Context, repoID, model string) (map[string][]float32, error) {
	out := make(map[string][]float32)
	if model == "" {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT record_id, vector FROM record_vectors WHERE repo_id = ? AND model = ?`, repoID, model)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			continue
		}
		if vec, err := embed.UnpackFloat32(blob); err == nil {
			out[id] = vec
		}
	}
	return out, rows.Err()
}

// ListMissingVectorRecords returns records in repoID lacking an embedding for model.
func (s *Store) ListMissingVectorRecords(ctx context.Context, repoID, model string) ([]memory.Record, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+selectRecordCols+`
		FROM records r
		WHERE r.repo_id = ?
		  AND NOT EXISTS (
		      SELECT 1 FROM record_vectors v WHERE v.record_id = r.id AND v.model = ?
		  )`, repoID, model)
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

// RebuildFTS repopulates records_fts atomically from the authoritative records table.
func (s *Store) RebuildFTS(ctx context.Context) (int, error) {
	var rebuilt int
	err := execWithBusyRetry(func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := tx.ExecContext(ctx, `DELETE FROM records_fts`); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+selectRecordCols+` FROM records`)
		if err != nil {
			return err
		}
		var recs []memory.Record
		for rows.Next() {
			r, err := scanRecord(rows)
			if err != nil {
				rows.Close()
				return err
			}
			recs = append(recs, r)
		}
		rows.Close()

		for _, r := range recs {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO records_fts (id, repo_id, summary, detail, paths, symbols, tags)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				r.ID, r.RepoID, r.Summary, r.Detail,
				strings.Join(r.PathGlobs, " "),
				strings.Join(r.Symbols, " "),
				strings.Join(r.Tags, " "),
			); err != nil {
				return err
			}
		}
		rebuilt = len(recs)
		return tx.Commit()
	})
	return rebuilt, err
}

// PruneOrphanEdges removes edges whose from_id or to_id no longer exists in records.
func (s *Store) PruneOrphanEdges(ctx context.Context, repoID string) (int64, error) {
	var removed int64
	err := execWithBusyRetry(func() error {
		res, err := s.db.ExecContext(ctx, `
			DELETE FROM record_edges
			WHERE repo_id = ?
			  AND (from_id NOT IN (SELECT id FROM records WHERE repo_id = ?)
			       OR to_id NOT IN (SELECT id FROM records WHERE repo_id = ?))`,
			repoID, repoID, repoID)
		if err != nil {
			return err
		}
		removed, _ = res.RowsAffected()
		return nil
	})
	return removed, err
}

// CheckIntegrity audits SQLite integrity, file/dir permissions, FTS5 parity, orphan edges, and vectors.
func (s *Store) CheckIntegrity(ctx context.Context, repoID, vectorModel string) (IntegrityReport, error) {
	var rep IntegrityReport
	_ = s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&rep.IntegrityMessage)
	rep.SQLiteIntegrityOK = strings.EqualFold(strings.TrimSpace(rep.IntegrityMessage), "ok")
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&rep.SchemaVersion)

	if info, err := os.Stat(filepath.Dir(s.path)); err == nil && info.Mode().Perm() == 0o700 {
		rep.DirModeOK = true
	}
	if info, err := os.Stat(s.path); err == nil && info.Mode().Perm() == 0o600 {
		rep.FileModeOK = true
	}

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE repo_id = ?`, repoID).Scan(&rep.RecordCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records_fts WHERE repo_id = ?`, repoID).Scan(&rep.FTSCount)
	rep.FTSInSync = rep.RecordCount == rep.FTSCount
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_edges WHERE repo_id = ?`, repoID).Scan(&rep.EdgeCount)
	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM record_edges
		WHERE repo_id = ?
		  AND (from_id NOT IN (SELECT id FROM records WHERE repo_id = ?)
		       OR to_id NOT IN (SELECT id FROM records WHERE repo_id = ?))`,
		repoID, repoID, repoID).Scan(&rep.OrphanEdgeCount)
	if vectorModel != "" {
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_vectors WHERE repo_id = ? AND model = ?`, repoID, vectorModel).Scan(&rep.VectorCount)
	}
	return rep, nil
}

// RepairPermissions enforces 0700 on the store directory and 0600 on the SQLite file.
func (s *Store) RepairPermissions() error {
	if err := os.Chmod(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return os.Chmod(s.path, 0o600)
}

// Search executes 4-channel Reciprocal Rank Fusion (RRF) combining structural path/symbol anchoring,
// FTS5 BM25 + CJK lexical matching, dense vector cosine similarity, and 1-hop graph proximity.
func (s *Store) Search(ctx context.Context, repoID string, opts SearchOptions) ([]memory.ScoredRecord, error) {
	statusFilter := memory.StatusActive
	if opts.IncludeInactive || !opts.AsOf.IsZero() {
		statusFilter = ""
	}
	rawCandidates, err := s.List(ctx, repoID, ListFilter{
		Kind:   opts.Kind,
		Status: statusFilter,
	})
	if err != nil {
		return nil, err
	}

	candidates := make([]memory.Record, 0, len(rawCandidates))
	recByID := make(map[string]memory.Record, len(rawCandidates))
	for _, r := range rawCandidates {
		if !opts.AsOf.IsZero() && !r.ValidAt(opts.AsOf) {
			continue
		}
		candidates = append(candidates, r)
		recByID[r.ID] = r
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	targetPaths := memory.NormalizeList(opts.Paths, true)
	targetSymbols := memory.NormalizeList(opts.Symbols, false)
	query := strings.TrimSpace(opts.Query)
	queryTerms := extractQueryTerms(query)
	ftsScores := s.queryFTS(ctx, repoID, query)

	var vecMap map[string][]float32
	if len(opts.QueryVector) > 0 && opts.VectorModel != "" {
		vecMap, _ = s.ListVectors(ctx, repoID, opts.VectorModel)
	}

	var pathRanks, lexRanks, vecRanks []rankItem
	matchedPathsByID := make(map[string][]string)
	hasStructuralFilter := len(targetPaths) > 0 || len(targetSymbols) > 0

	for _, rec := range candidates {
		pScore, mPaths := scorePathMatch(rec.PathGlobs, targetPaths)
		sScore := scoreSymbolMatch(rec, targetSymbols)
		if pScore+sScore > 0 {
			pathRanks = append(pathRanks, rankItem{id: rec.ID, score: pScore + sScore})
			matchedPathsByID[rec.ID] = mPaths
		}

		lScore := scoreLexical(rec, query, queryTerms, ftsScores[rec.ID])
		if lScore > 0 {
			lexRanks = append(lexRanks, rankItem{id: rec.ID, score: lScore})
		}

		if len(opts.QueryVector) > 0 {
			if rv, ok := vecMap[rec.ID]; ok {
				if sim := embed.CosineSimilarity(opts.QueryVector, rv); sim >= 0.14 {
					vecRanks = append(vecRanks, rankItem{id: rec.ID, score: sim})
				}
			}
		}
	}

	sortRank := func(items []rankItem) map[string]int {
		sort.Slice(items, func(i, j int) bool {
			if items[i].score != items[j].score {
				return items[i].score > items[j].score
			}
			return items[i].id < items[j].id
		})
		out := make(map[string]int, len(items))
		for idx, it := range items {
			out[it.id] = idx + 1
		}
		return out
	}

	pathRankPos := sortRank(pathRanks)
	lexRankPos := sortRank(lexRanks)
	vecRankPos := sortRank(vecRanks)

	// Optional Channel 4: 1-hop graph neighbors from top seed hits.
	graphBoost := make(map[string]float64)
	if opts.IncludeGraph {
		seedIDs := collectTopSeeds(pathRanks, lexRanks, vecRanks, 5)
		for _, seed := range seedIDs {
			edges, err := s.EdgesFor(ctx, repoID, seed, false)
			if err != nil {
				continue
			}
			for _, e := range edges {
				if e.Relation == memory.RelSupersedes {
					continue
				}
				nb := e.ToID
				if nb == seed {
					nb = e.FromID
				}
				if _, valid := recByID[nb]; valid {
					graphBoost[nb] += 0.012
				}
			}
		}
	}

	const rrfK = 60.0
	var scored []memory.ScoredRecord
	for _, rec := range candidates {
		var channels []string
		rrf := 0.0

		if r, ok := pathRankPos[rec.ID]; ok {
			rrf += 1.35 / (rrfK + float64(r))
			channels = append(channels, "path")
		}
		if r, ok := lexRankPos[rec.ID]; ok {
			rrf += 1.25 / (rrfK + float64(r))
			channels = append(channels, "lexical")
		}
		if r, ok := vecRankPos[rec.ID]; ok {
			rrf += 0.95 / (rrfK + float64(r))
			channels = append(channels, "vector")
		}
		if gb := graphBoost[rec.ID]; gb > 0 {
			rrf += math.Min(0.024, gb)
			channels = append(channels, "graph")
		}

		// Filter out completely unmatched records when the caller supplied a query or structural filter.
		if (hasStructuralFilter || query != "") && len(channels) == 0 {
			continue
		}

		// Scale RRF into a human-legible score (0..10 range) and fold in engineering priors.
		total := rrf * 180.0
		total += kindWeight(rec.Kind, rec.BranchHint, opts.Branch)
		total *= 0.7 + 0.3*rec.EffectiveConfidence()
		if rec.AccessCount > 0 {
			total += math.Min(0.45, 0.15*math.Log1p(float64(rec.AccessCount)))
		}
		ageDays := math.Max(0, time.Since(rec.CreatedAt).Hours()/24.0)
		total += 0.25 / (1.0 + ageDays/30.0)

		scored = append(scored, memory.ScoredRecord{
			Record:       rec,
			Score:        math.Round(total*1000) / 1000,
			MatchedPaths: matchedPathsByID[rec.ID],
			Channels:     channels,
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

type rankItem struct {
	id    string
	score float64
}

func collectTopSeeds(pathRanks, lexRanks, vecRanks []rankItem, maxPerChannel int) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, list := range [][]rankItem{pathRanks, lexRanks, vecRanks} {
		for i := 0; i < len(list) && i < maxPerChannel; i++ {
			id := list[i].id
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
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

func scoreSymbolMatch(rec memory.Record, targetSymbols []string) float64 {
	if len(targetSymbols) == 0 {
		return 0
	}
	have := make(map[string]struct{}, len(rec.Symbols)+len(rec.SymbolAnchors))
	for _, s := range rec.Symbols {
		have[strings.ToLower(s)] = struct{}{}
	}
	for _, a := range rec.SymbolAnchors {
		have[strings.ToLower(a.Symbol)] = struct{}{}
		if idx := strings.LastIndex(a.Symbol, "."); idx >= 0 {
			have[strings.ToLower(a.Symbol[idx+1:])] = struct{}{}
		}
	}
	score := 0.0
	for _, ts := range targetSymbols {
		low := strings.ToLower(ts)
		if _, ok := have[low]; ok {
			score += 5.0
		}
	}
	return score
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
	var kind, status, pathsJSON, symbolsJSON, anchorsJSON, tagsJSON string
	var lastRecalledStr, validFromStr, validToStr, createdStr, updatedStr string
	err := rs.Scan(
		&rec.ID, &rec.RepoID, &kind, &status, &rec.Summary, &rec.Detail,
		&rec.CommitSHA, &rec.BranchHint, &pathsJSON, &symbolsJSON, &anchorsJSON,
		&tagsJSON, &rec.SupersededBy, &rec.Confidence, &rec.AccessCount,
		&lastRecalledStr, &validFromStr, &validToStr, &createdStr, &updatedStr,
	)
	if err != nil {
		return memory.Record{}, err
	}
	rec.Kind = memory.Kind(kind)
	rec.Status = memory.Status(status)
	_ = json.Unmarshal([]byte(pathsJSON), &rec.PathGlobs)
	_ = json.Unmarshal([]byte(symbolsJSON), &rec.Symbols)
	_ = json.Unmarshal([]byte(anchorsJSON), &rec.SymbolAnchors)
	_ = json.Unmarshal([]byte(tagsJSON), &rec.Tags)
	rec.LastRecalledAt = parseTimeOpt(lastRecalledStr)
	rec.ValidFrom = parseTimeOpt(validFromStr)
	rec.ValidTo = parseTimeOpt(validToStr)
	rec.CreatedAt = parseTimeOpt(createdStr)
	rec.UpdatedAt = parseTimeOpt(updatedStr)
	return rec, nil
}

func scanEdges(rows *sql.Rows) ([]memory.Edge, error) {
	var out []memory.Edge
	for rows.Next() {
		var e memory.Edge
		var rel, vfStr, vtStr, crStr string
		if err := rows.Scan(&e.ID, &e.RepoID, &e.FromID, &e.ToID, &rel, &e.Note, &vfStr, &vtStr, &crStr); err != nil {
			return nil, err
		}
		e.Relation = memory.Relation(rel)
		e.ValidFrom = parseTimeOpt(vfStr)
		e.ValidTo = parseTimeOpt(vtStr)
		e.CreatedAt = parseTimeOpt(crStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

func formatTimeOpt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func parseTimeOpt(s string) time.Time {
	if strings.TrimSpace(s) == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
