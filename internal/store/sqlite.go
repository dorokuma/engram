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
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/bmatcuk/doublestar/v4"
	_ "modernc.org/sqlite"

	"github.com/dorokuma/engram/internal/embed"
	"github.com/dorokuma/engram/internal/memory"
)

const (
	currentSchemaVersion    = 3
	currentSchemaVersionStr = "3"
)

var ErrNotFound = errors.New("memory record not found")

type roFileStamp struct {
	info            os.FileInfo
	size            int64
	modTime         time.Time
	hasHeader       bool
	changeCounter   [4]byte
	versionValidFor [4]byte
}

// Store persists Git-anchored bi-temporal memory records, graph edges, and dense vectors
// in a pure-Go SQLite WAL database.
type Store struct {
	db          *sql.DB
	path        string
	managedDir  bool
	readOnly    bool
	roMu        sync.Mutex
	roClosed    bool
	roImmutable atomic.Bool
	roDB        atomic.Pointer[sql.DB]
	roStamp     roFileStamp
}

// OpenOptions configures permission and directory management behavior for OpenWithOptions.
type OpenOptions struct {
	// ReadOnlyPermsCheck skips mutating directory, database, and sidecar permissions during Open,
	// allowing diagnostic commands (e.g., `doctor` without `--fix`) to observe real on-disk modes.
	ReadOnlyPermsCheck bool
	// ManagedDir explicitly marks filepath.Dir(dbPath) as a dedicated engram-managed directory
	// whose permissions may be enforced to 0700 (shared/system directories are still never chmodded).
	ManagedDir bool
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
	AnchorID  string
	Before    int
	BeforeSet bool // When true, Before == 0 is honored explicitly instead of defaulting to 3.
	After     int
	AfterSet  bool // When true, After == 0 is honored explicitly instead of defaulting to 3.
	Branch    string
	Kind      memory.Kind
	Since     time.Time
	Until     time.Time
	Limit     int
}

// IntegrityReport captures low-level SQLite and index health diagnostics for `doctor`.
type IntegrityReport struct {
	SQLiteIntegrityOK bool   `json:"sqlite_integrity_ok"`
	IntegrityMessage  string `json:"integrity_message"`
	SchemaVersion     string `json:"schema_version"`
	DirModeOK         bool   `json:"dir_mode_ok"`
	FileModeOK        bool   `json:"file_mode_ok"`
	SidecarModeOK     bool   `json:"sidecar_mode_ok"`
	RecordCount       int    `json:"record_count"`
	FTSCount          int    `json:"fts_count"`
	FTSInSync         bool   `json:"fts_in_sync"`
	EdgeCount         int    `json:"edge_count"`
	OrphanEdgeCount   int    `json:"orphan_edge_count"`
	VectorCount       int    `json:"vector_count"`
}

// Open opens or initializes the SQLite database at dbPath with private permissions
// and transparently migrates schema v1/v2 -> v3 under a cross-process initialization lock.
func Open(dbPath string) (*Store, error) {
	return OpenWithOptions(dbPath, OpenOptions{})
}

// OpenWithOptions opens or initializes the SQLite database at dbPath with configurable permission behavior.
func OpenWithOptions(dbPath string, opts OpenOptions) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("database path must not be empty")
	}
	dir := filepath.Dir(dbPath)
	// Reject symlinked store components before any MkdirAll/Chmod/Open: a swapped
	// <commonDir>/engram directory or engram.db file must never redirect chmod, the init lock,
	// or the database itself to a path outside the repository.
	if err := rejectStoreSymlinkComponents(dbPath); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(dir)
	dirExisted := statErr == nil
	if !dirExisted {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create store dir: %w", err)
		}
	}

	managedDir := !isSharedOrSystemDir(dir) && (opts.ManagedDir || !dirExisted || isManagedEngramDir(dir))
	if !opts.ReadOnlyPermsCheck && managedDir {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod store dir: %w", err)
		}
	}

	dsn := sqliteDSN(dbPath, false)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{
		db:         db,
		path:       dbPath,
		managedDir: managedDir,
	}
	if err := s.initSchemaLocked(dbPath + ".init.lock"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !opts.ReadOnlyPermsCheck {
		if err := os.Chmod(dbPath, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("chmod sqlite db: %w", err)
		}
		if err := chmodSidecars(dbPath, 0o600); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

// rejectStoreSymlinkComponents rejects symlinked store components (the engram directory plus the
// database file, init lock, and WAL/SHM sidecars) so no open path can be redirected outside the
// repository. Both OpenWithOptions and OpenReadOnly run it before touching the filesystem.
func rejectStoreSymlinkComponents(dbPath string) error {
	if err := rejectSymlinkComponent(filepath.Dir(dbPath), "engram store directory"); err != nil {
		return err
	}
	for _, p := range []struct{ path, what string }{
		{dbPath, "engram database file"},
		{dbPath + ".init.lock", "engram init lock"},
		{dbPath + "-wal", "engram WAL sidecar"},
		{dbPath + "-shm", "engram SHM sidecar"},
	} {
		if err := rejectSymlinkComponent(p.path, p.what); err != nil {
			return err
		}
	}
	return nil
}

// OpenReadOnly opens an existing SQLite database strictly in read-only mode without creating the
// store directory, database file, or init lock, without modifying permissions, and without running
// schema migrations. Its sidecar contract matches readOnlyQuery: a quiescent store (no non-empty
// -wal and no -shm) opens with mode=ro&immutable=1 for strictly zero on-disk effect, while a
// non-empty -wal or any -shm uses plain mode=ro and honours WAL locking; a crash-left non-empty
// -wal without -shm may rebuild the -shm per SQLite's WAL protocol, and a non-writable directory
// fails closed with an error.
func OpenReadOnly(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("database path must not be empty")
	}
	if err := rejectStoreSymlinkComponents(dbPath); err != nil {
		return nil, err
	}
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("stat sqlite db: %w", err)
	}
	useImmutable := !hasActiveOrPendingWAL(dbPath)
	var stamp roFileStamp
	if useImmutable {
		var stampErr error
		stamp, stampErr = captureROFileStamp(dbPath)
		if stampErr != nil {
			return nil, fmt.Errorf("stat sqlite db: %w", stampErr)
		}
		if hasActiveOrPendingWAL(dbPath) {
			useImmutable = false
		}
	}
	db, err := sql.Open("sqlite", sqliteDSNWithQuery(dbPath, readOnlyQueryFor(useImmutable)))
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{
		db:         db,
		path:       dbPath,
		managedDir: isManagedEngramDir(filepath.Dir(dbPath)),
		readOnly:   true,
		roStamp:    stamp,
	}
	s.roDB.Store(db)
	s.roImmutable.Store(useImmutable)

	ver, hasVer, err := s.readSchemaVersion(context.Background())
	// Close the immutable=1 TOCTOU window: if a writer activated WAL or modified the main DB
	// between the pre-open stat and the first query, or if the immutable snapshot hit a corrupt/IO
	// error, discard it and reopen under the standard mode=ro WAL protocol.
	if useImmutable && s.roImmutable.Load() && (hasActiveOrPendingWAL(dbPath) || isReadOnlyCorruptOrIOErr(err) || roFileChanged(dbPath, s.roStamp)) {
		if retryErr := s.upgradeReadOnlyWAL(); retryErr != nil {
			_ = s.Close()
			return nil, retryErr
		}
		ver, hasVer, err = s.readSchemaVersion(context.Background())
	}
	if err != nil && !s.roImmutable.Load() && isReadOnlyWALAccessErr(err) && hasActiveOrPendingWAL(dbPath) {
		_ = s.Close()
		return nil, fmt.Errorf("read-only WAL access failed (active WAL/SHM present): %w", err)
	}
	if err == nil && hasVer && ver > currentSchemaVersion {
		_ = s.Close()
		return nil, fmt.Errorf("unsupported database schema version %d (this binary supports up to %d); please upgrade engram", ver, currentSchemaVersion)
	}
	return s, nil
}

func sqliteDSN(dbPath string, readOnly bool) string {
	rawQuery := "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	if readOnly {
		rawQuery = readOnlyQuery(dbPath)
	}
	return sqliteDSNWithQuery(dbPath, rawQuery)
}

func sqliteDSNWithQuery(dbPath, rawQuery string) string {
	p := dbPath
	if abs, err := filepath.Abs(dbPath); err == nil {
		p = abs
	}
	slashed := filepath.ToSlash(p)
	u := url.URL{
		Scheme:   "file",
		OmitHost: !strings.HasPrefix(slashed, "/"),
		Path:     slashed,
		RawQuery: rawQuery,
	}
	return u.String()
}

// readOnlyQueryFor returns the URI parameters for a strictly read-only connection.
func readOnlyQueryFor(immutable bool) string {
	const pragmas = "&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=query_only(1)"
	if immutable {
		return "mode=ro&immutable=1" + pragmas
	}
	return "mode=ro" + pragmas
}

// readOnlyQuery returns the URI parameters for a strictly read-only connection. Both variants
// carry mode=ro (no writes at the VFS layer) and query_only(1) (no writes at the SQL layer).
//
// The exact contract is:
//   - Quiescent store: no non-empty -wal and no -shm -> mode=ro&immutable=1. SQLite treats the
//     database file as unchanging media, so no lock, no sidecar, and no directory entry is ever
//     created or rewritten — the strict zero-on-disk-effect path for --read-only.
//   - Active or pending WAL: a non-empty -wal (un-checkpointed committed frames) or any existing
//     -shm (a live connection holds the wal-index) -> plain mode=ro, so SQLite honours WAL locking
//     and reads every committed frame instead of silently serving a stale immutable snapshot. When
//     only a crash-left non-empty -wal exists without -shm, SQLite rebuilds the -shm per the WAL
//     protocol; in a non-writable directory that fails closed with an error rather than returning
//     stale data.
//
// OpenReadOnly re-checks WAL presence and corrupt/IO errors after opening and upgrades any
// immutable=1 handle transparently to plain mode=ro if a concurrent writer activates WAL.
func readOnlyQuery(dbPath string) string {
	return readOnlyQueryFor(!hasActiveOrPendingWAL(dbPath))
}

// hasActiveOrPendingWAL reports whether SQLite must take the WAL read path instead of immutable=1:
// a non-empty -wal holds committed frames the main database file does not have yet, and any -shm
// (regardless of size) means a live connection owns the wal-index, so skipping WAL locking could
// observe a torn read or a stale snapshot while a writer checkpoints. Non-IsNotExist stat errors
// conservatively return true so callers do not assume quiescence blindly.
func hasActiveOrPendingWAL(dbPath string) bool {
	if fi, err := os.Stat(dbPath + "-wal"); err == nil {
		if fi.Size() > 0 {
			return true
		}
	} else if !os.IsNotExist(err) {
		return true
	}
	if _, err := os.Stat(dbPath + "-shm"); err == nil || !os.IsNotExist(err) {
		return true
	}
	return false
}

func isReadOnlyCorruptOrIOErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_CORRUPT") ||
		strings.Contains(msg, "SQLITE_IOERR") ||
		strings.Contains(msg, "SQLITE_NOTADB") ||
		strings.Contains(msg, "database disk image is malformed") ||
		strings.Contains(msg, "disk I/O error") ||
		strings.Contains(msg, "file is not a database")
}

func isReadOnlyWALAccessErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_READONLY") ||
		strings.Contains(msg, "SQLITE_CANTOPEN") ||
		strings.Contains(msg, "attempt to write a readonly database") ||
		strings.Contains(msg, "unable to open database file")
}

func captureROFileStamp(dbPath string) (roFileStamp, error) {
	fi, err := os.Lstat(dbPath)
	if err != nil {
		return roFileStamp{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return roFileStamp{}, errors.New("engram database file must not be a symbolic link")
	}
	stamp := roFileStamp{
		info:    fi,
		size:    fi.Size(),
		modTime: fi.ModTime(),
	}
	// Read SQLite's 100-byte header (file change counter at 24..27 and version-valid-for at 92..95)
	// so even same-size writes committed within one filesystem mtime tick are detected without writes.
	if fi.Size() >= 100 && fi.Mode().IsRegular() {
		f, err := os.Open(dbPath)
		if err != nil {
			return roFileStamp{}, err
		}
		var hdr [100]byte
		n, readErr := f.Read(hdr[:])
		_ = f.Close()
		if readErr == nil && n == len(hdr) {
			stamp.hasHeader = true
			copy(stamp.changeCounter[:], hdr[24:28])
			copy(stamp.versionValidFor[:], hdr[92:96])
		}
	}
	return stamp, nil
}

func roFileChanged(dbPath string, prev roFileStamp) bool {
	if prev.info == nil {
		return true
	}
	cur, err := captureROFileStamp(dbPath)
	if err != nil {
		return true
	}
	if cur.size != prev.size || !cur.modTime.Equal(prev.modTime) || !os.SameFile(prev.info, cur.info) {
		return true
	}
	if prev.hasHeader != cur.hasHeader {
		return true
	}
	if prev.hasHeader && (prev.changeCounter != cur.changeCounter || prev.versionValidFor != cur.versionValidFor) {
		return true
	}
	return false
}

func (s *Store) upgradeReadOnlyWAL() error {
	s.roMu.Lock()
	defer s.roMu.Unlock()
	if s.roClosed {
		return sql.ErrConnDone
	}
	if !s.roImmutable.Load() {
		return nil
	}
	if err := rejectStoreSymlinkComponents(s.path); err != nil {
		return err
	}
	walDB, err := sql.Open("sqlite", sqliteDSNWithQuery(s.path, readOnlyQueryFor(false)))
	if err != nil {
		return fmt.Errorf("reopen sqlite read-only with WAL protocol: %w", err)
	}
	walDB.SetMaxOpenConns(1)
	s.roDB.Store(walDB)
	s.roImmutable.Store(false)
	return nil
}

func (s *Store) roConn() (*sql.DB, bool, error) {
	if s.roImmutable.Load() {
		if !hasActiveOrPendingWAL(s.path) && !roFileChanged(s.path, s.roStamp) {
			if db := s.roDB.Load(); db != nil {
				return db, true, nil
			}
			return nil, false, sql.ErrConnDone
		}
		if err := s.upgradeReadOnlyWAL(); err != nil {
			return nil, false, err
		}
	}
	if db := s.roDB.Load(); db != nil {
		return db, false, nil
	}
	if s.readOnly {
		return nil, false, sql.ErrConnDone
	}
	return s.db, false, nil
}

func (s *Store) execRead(ctx context.Context, fn func(db *sql.DB) error) error {
	upgraded := false
	return execWithBusyRetry(ctx, func() error {
		db, usedImmutable, err := s.roConn()
		if err != nil {
			return err
		}
		err = fn(db)
		if err != nil && usedImmutable && !upgraded && !errors.Is(err, sql.ErrConnDone) &&
			(isReadOnlyCorruptOrIOErr(err) || hasActiveOrPendingWAL(s.path) || (errors.Is(err, ErrNotFound) && roFileChanged(s.path, s.roStamp))) {
			upgraded = true
			if upErr := s.upgradeReadOnlyWAL(); upErr != nil {
				return upErr
			}
			walDB, _, connErr := s.roConn()
			if connErr != nil {
				return connErr
			}
			err = fn(walDB)
		}
		return err
	})
}

// rejectSymlinkComponent rejects a path whose final component is a symbolic link, so a swapped
// engram store directory, database file, init lock, or WAL sidecar can never be followed to
// chmod, lock, or open a target elsewhere. Only the last segment is inspected: intermediate
// system symlinks (e.g. /var -> /private/var) stay harmless, while a missing path is fine.
func rejectSymlinkComponent(path, what string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", what, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symbolic link", what)
	}
	return nil
}

func chmodSidecars(dbPath string, mode os.FileMode) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		sidecar := dbPath + suffix
		if err := os.Chmod(sidecar, mode); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("chmod sqlite sidecar %s: %w", filepath.Base(sidecar), err)
		}
	}
	return nil
}

func isSharedOrSystemDir(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	} else {
		abs = filepath.Clean(abs)
	}
	candidates := []string{abs}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		candidates = append(candidates, filepath.Clean(resolved))
	}

	protected := []string{
		string(filepath.Separator),
		"/tmp",
		"/var/tmp",
		"/var",
		"/etc",
		"/usr",
		"/root",
		"/home",
	}
	if tmp := os.TempDir(); tmp != "" {
		protected = append(protected, filepath.Clean(tmp))
		if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
			protected = append(protected, filepath.Clean(resolved))
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		protected = append(protected, filepath.Clean(home))
		if resolved, err := filepath.EvalSymlinks(home); err == nil {
			protected = append(protected, filepath.Clean(resolved))
		}
	}
	for _, c := range candidates {
		for _, p := range protected {
			if c == p {
				return true
			}
		}
	}
	return false
}

func isManagedEngramDir(dir string) bool {
	if isSharedOrSystemDir(dir) {
		return false
	}
	clean := filepath.Clean(dir)
	if filepath.Base(clean) != "engram" {
		return false
	}
	parent := filepath.Dir(clean)
	if filepath.Base(parent) == ".git" {
		return true
	}
	headInfo, herr := os.Stat(filepath.Join(parent, "HEAD"))
	objInfo, oerr := os.Stat(filepath.Join(parent, "objects"))
	return herr == nil && !headInfo.IsDir() && oerr == nil && objInfo.IsDir()
}

// Path returns the filesystem path of the SQLite database.
func (s *Store) Path() string {
	return s.path
}

// Close closes the underlying SQLite connection (including any upgraded read-only WAL handle).
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.roMu.Lock()
	if s.roClosed {
		s.roMu.Unlock()
		return nil
	}
	s.roClosed = true
	s.roImmutable.Store(false)
	roDB := s.roDB.Swap(nil)
	s.roMu.Unlock()

	var firstErr error
	if roDB != nil && roDB != s.db {
		if err := roDB.Close(); err != nil {
			firstErr = err
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Store) readSchemaVersion(ctx context.Context) (int, bool, error) {
	var raw string
	var exists bool
	err := s.execRead(ctx, func(db *sql.DB) error {
		exists = false
		raw = ""
		e := db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&raw)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			if strings.Contains(e.Error(), "no such table") {
				return nil
			}
			return e
		}
		exists = true
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	if !exists {
		return 0, false, nil
	}
	ver, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, true, fmt.Errorf("invalid schema_version %q: %w", raw, err)
	}
	return ver, true, nil
}

func (s *Store) initSchemaLocked(lockPath string) error {
	ctx := context.Background()
	ver, hasVer, err := s.readSchemaVersion(ctx)
	if err != nil {
		return err
	}
	if hasVer {
		if ver > currentSchemaVersion {
			return fmt.Errorf("unsupported database schema version %d (this binary supports up to %d); please upgrade engram", ver, currentSchemaVersion)
		}
		if ver == currentSchemaVersion {
			return nil
		}
	}

	unlock, err := acquireInitLock(lockPath)
	if err != nil {
		return fmt.Errorf("acquire init lock: %w", err)
	}
	defer unlock()

	ver, hasVer, err = s.readSchemaVersion(ctx)
	if err != nil {
		return err
	}
	if hasVer {
		if ver > currentSchemaVersion {
			return fmt.Errorf("unsupported database schema version %d (this binary supports up to %d); please upgrade engram", ver, currentSchemaVersion)
		}
		if ver == currentSchemaVersion {
			return nil
		}
	}

	return s.initAndMigrateSchema(ctx)
}

func (s *Store) initAndMigrateSchema(ctx context.Context) error {
	pragmas := []string{
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA synchronous = NORMAL;`,
	}
	for _, stmt := range pragmas {
		if err := execWithBusyRetry(ctx, func() error {
			_, err := s.db.ExecContext(ctx, stmt)
			return err
		}); err != nil {
			return fmt.Errorf("init pragma (%s): %w", firstLine(stmt), err)
		}
	}

	return execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		baseStmts := []string{
			`CREATE TABLE IF NOT EXISTS schema_meta (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS records (
				id TEXT NOT NULL,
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
				updated_at TEXT NOT NULL,
				PRIMARY KEY (repo_id, id)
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
				id TEXT NOT NULL,
				repo_id TEXT NOT NULL,
				from_id TEXT NOT NULL,
				to_id TEXT NOT NULL,
				relation TEXT NOT NULL,
				note TEXT NOT NULL DEFAULT '',
				valid_from TEXT NOT NULL,
				valid_to TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				PRIMARY KEY (repo_id, id),
				UNIQUE(repo_id, from_id, to_id, relation)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_edges_repo_from ON record_edges(repo_id, from_id);`,
			`CREATE INDEX IF NOT EXISTS idx_edges_repo_to ON record_edges(repo_id, to_id);`,
			`CREATE TABLE IF NOT EXISTS record_vectors (
				record_id TEXT NOT NULL,
				repo_id TEXT NOT NULL,
				model TEXT NOT NULL,
				dims INTEGER NOT NULL,
				vector BLOB NOT NULL,
				updated_at TEXT NOT NULL,
				PRIMARY KEY (repo_id, record_id, model)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_vectors_repo_model ON record_vectors(repo_id, model);`,
		}
		for _, stmt := range baseStmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("init schema (%s): %w", firstLine(stmt), err)
			}
		}

		// Safely add v2 columns if upgrading an existing v1 database.
		cols, err := tableColumnsTx(ctx, tx, "records")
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
			if _, err := tx.ExecContext(ctx, m.ddl); err != nil {
				return fmt.Errorf("migrate column %s: %w", m.col, err)
			}
		}

		// Migrate legacy single-column PKs from v1/v2 to repo-scoped composite PKs in v3.
		if err := migrateRecordsPKv3Tx(ctx, tx); err != nil {
			return err
		}
		if err := migrateEdgesPKv3Tx(ctx, tx); err != nil {
			return err
		}
		if err := migrateVectorsPKv3Tx(ctx, tx); err != nil {
			return err
		}

		// Backfill valid_from/valid_to and legacy valid non-self superseded_by links into record_edges.
		backfills := []string{
			`UPDATE records SET valid_from = created_at WHERE valid_from = ''`,
			`UPDATE records SET valid_to = updated_at WHERE status IN ('superseded', 'archived') AND valid_to = ''`,
			`INSERT OR IGNORE INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
			 SELECT 'edg_' || substr(hex(randomblob(6)), 1, 12), repo_id, superseded_by, id, 'supersedes', 'migrated from v1', updated_at, '', updated_at
			 FROM records
			 WHERE superseded_by <> ''
			   AND superseded_by <> id
			   AND EXISTS (
			       SELECT 1 FROM records r2
			       WHERE r2.repo_id = records.repo_id AND r2.id = records.superseded_by
			   )`,
			`INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '` + currentSchemaVersionStr + `')`,
		}
		for _, stmt := range backfills {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("backfill schema v%d (%s): %w", currentSchemaVersion, firstLine(stmt), err)
			}
		}

		return tx.Commit()
	})
}

func migrateRecordsPKv3Tx(ctx context.Context, tx *sql.Tx) error {
	pk, err := tablePKColumnsTx(ctx, tx, "records")
	if err != nil {
		return fmt.Errorf("inspect records pk: %w", err)
	}
	if equalStringSlices(pk, []string{"repo_id", "id"}) {
		return nil
	}
	stmts := []string{
		`CREATE TABLE records_v3 (
			id TEXT NOT NULL,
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
			updated_at TEXT NOT NULL,
			PRIMARY KEY (repo_id, id)
		);`,
		`INSERT OR IGNORE INTO records_v3 (
			id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
			path_globs_json, symbols_json, symbol_anchors_json, tags_json, superseded_by,
			confidence, access_count, last_recalled_at, valid_from, valid_to, created_at, updated_at
		) SELECT
			id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
			path_globs_json, symbols_json, symbol_anchors_json, tags_json, superseded_by,
			confidence, access_count, last_recalled_at, valid_from, valid_to, created_at, updated_at
		FROM records;`,
		`DROP TABLE records;`,
		`ALTER TABLE records_v3 RENAME TO records;`,
		`CREATE INDEX IF NOT EXISTS idx_records_repo_status ON records(repo_id, status, kind);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate records pk v3 (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func migrateEdgesPKv3Tx(ctx context.Context, tx *sql.Tx) error {
	pk, err := tablePKColumnsTx(ctx, tx, "record_edges")
	if err != nil {
		return fmt.Errorf("inspect record_edges pk: %w", err)
	}
	if equalStringSlices(pk, []string{"repo_id", "id"}) {
		return nil
	}
	stmts := []string{
		`CREATE TABLE record_edges_v3 (
			id TEXT NOT NULL,
			repo_id TEXT NOT NULL,
			from_id TEXT NOT NULL,
			to_id TEXT NOT NULL,
			relation TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			valid_from TEXT NOT NULL,
			valid_to TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			PRIMARY KEY (repo_id, id),
			UNIQUE(repo_id, from_id, to_id, relation)
		);`,
		`INSERT OR IGNORE INTO record_edges_v3 (
			id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
		) SELECT
			id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
		FROM record_edges;`,
		`DROP TABLE record_edges;`,
		`ALTER TABLE record_edges_v3 RENAME TO record_edges;`,
		`CREATE INDEX IF NOT EXISTS idx_edges_repo_from ON record_edges(repo_id, from_id);`,
		`CREATE INDEX IF NOT EXISTS idx_edges_repo_to ON record_edges(repo_id, to_id);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate record_edges pk v3 (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func migrateVectorsPKv3Tx(ctx context.Context, tx *sql.Tx) error {
	pk, err := tablePKColumnsTx(ctx, tx, "record_vectors")
	if err != nil {
		return fmt.Errorf("inspect record_vectors pk: %w", err)
	}
	if equalStringSlices(pk, []string{"repo_id", "record_id", "model"}) {
		return nil
	}
	stmts := []string{
		`CREATE TABLE record_vectors_v3 (
			record_id TEXT NOT NULL,
			repo_id TEXT NOT NULL,
			model TEXT NOT NULL,
			dims INTEGER NOT NULL,
			vector BLOB NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (repo_id, record_id, model)
		);`,
		`INSERT OR IGNORE INTO record_vectors_v3 (record_id, repo_id, model, dims, vector, updated_at)
		 SELECT v.record_id, v.repo_id, v.model, v.dims, v.vector, v.updated_at
		 FROM record_vectors v
		 WHERE EXISTS (
		     SELECT 1 FROM records r WHERE r.repo_id = v.repo_id AND r.id = v.record_id
		 );`,
		`DROP TABLE record_vectors;`,
		`ALTER TABLE record_vectors_v3 RENAME TO record_vectors;`,
		`CREATE INDEX IF NOT EXISTS idx_vectors_repo_model ON record_vectors(repo_id, model);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate record_vectors pk v3 (%s): %w", firstLine(stmt), err)
		}
	}
	return nil
}

func tableColumnsTx(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+table+")")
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

func tablePKColumnsTx(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pkCol struct {
		order int
		name  string
	}
	var pks []pkCol
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		if pk > 0 {
			pks = append(pks, pkCol{order: pk, name: name})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(pks, func(i, j int) bool { return pks[i].order < pks[j].order })
	out := make([]string, len(pks))
	for i, c := range pks {
		out[i] = c.name
	}
	return out, nil
}

func equalStringSlices(a, b []string) bool {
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

func isBusyError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") ||
		strings.Contains(msg, "SQLITE_LOCKED") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func execWithBusyRetry(ctx context.Context, fn func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	delay := 15 * time.Millisecond
	for attempt := 0; attempt < 12; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		err = fn()
		if !isBusyError(err) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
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

type preparedRecord struct {
	rec         memory.Record
	pathsJSON   string
	symbolsJSON string
	anchorsJSON string
	tagsJSON    string
}

func prepareRecordForInsert(rec memory.Record) (preparedRecord, error) {
	if strings.TrimSpace(rec.RepoID) == "" {
		return preparedRecord{}, errors.New("repo_id must not be empty")
	}
	for _, raw := range rec.PathGlobs {
		trimmed := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "/") {
			return preparedRecord{}, fmt.Errorf("path glob %q: path must be repository-relative (no leading slash)", raw)
		}
	}
	rec.PathGlobs = memory.NormalizeList(rec.PathGlobs, true)
	rec.Symbols = memory.NormalizeList(rec.Symbols, false)
	rec.Tags = memory.NormalizeList(rec.Tags, false)
	if rec.Status == "" {
		rec.Status = memory.StatusActive
	}
	// Validate BEFORE coercing unset confidence (0 -> 1.0) so negative/NaN/Inf values are rejected.
	if err := rec.Validate(); err != nil {
		return preparedRecord{}, err
	}
	if rec.Confidence == 0 {
		rec.Confidence = 1.0
	}
	if len(rec.SymbolAnchors) > 0 {
		normAnchors := make([]memory.SymbolAnchor, len(rec.SymbolAnchors))
		for i, a := range rec.SymbolAnchors {
			a.Path = memory.NormalizePath(a.Path)
			normAnchors[i] = a
		}
		rec.SymbolAnchors = normAnchors
	}
	if strings.TrimSpace(rec.ID) == "" {
		id, err := newPrefixedID("mem_")
		if err != nil {
			return preparedRecord{}, fmt.Errorf("generate id: %w", err)
		}
		rec.ID = id
	}
	now := time.Now().UTC().Truncate(time.Second)
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC().Truncate(time.Second)
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.CreatedAt
	} else {
		rec.UpdatedAt = rec.UpdatedAt.UTC().Truncate(time.Second)
	}
	if rec.ValidFrom.IsZero() {
		rec.ValidFrom = rec.CreatedAt
	} else {
		rec.ValidFrom = rec.ValidFrom.UTC().Truncate(time.Second)
	}
	if rec.ValidTo.IsZero() && (rec.Status == memory.StatusArchived || rec.Status == memory.StatusSuperseded) {
		rec.ValidTo = rec.UpdatedAt
	} else if !rec.ValidTo.IsZero() {
		rec.ValidTo = rec.ValidTo.UTC().Truncate(time.Second)
	}
	if !rec.LastRecalledAt.IsZero() {
		rec.LastRecalledAt = rec.LastRecalledAt.UTC().Truncate(time.Second)
	}

	pathsJSON, err := json.Marshal(rec.PathGlobs)
	if err != nil {
		return preparedRecord{}, err
	}
	symbolsJSON, err := json.Marshal(nonNilSlice(rec.Symbols))
	if err != nil {
		return preparedRecord{}, err
	}
	anchors := rec.SymbolAnchors
	if anchors == nil {
		anchors = []memory.SymbolAnchor{}
	}
	anchorsJSON, err := json.Marshal(anchors)
	if err != nil {
		return preparedRecord{}, err
	}
	tagsJSON, err := json.Marshal(nonNilSlice(rec.Tags))
	if err != nil {
		return preparedRecord{}, err
	}
	return preparedRecord{
		rec:         rec,
		pathsJSON:   string(pathsJSON),
		symbolsJSON: string(symbolsJSON),
		anchorsJSON: string(anchorsJSON),
		tagsJSON:    string(tagsJSON),
	}, nil
}

func insertPreparedTx(ctx context.Context, tx *sql.Tx, prep preparedRecord) error {
	rec := prep.rec
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO records (
			id, repo_id, kind, status, summary, detail, commit_sha, branch_hint,
			path_globs_json, symbols_json, symbol_anchors_json, tags_json, superseded_by,
			confidence, access_count, last_recalled_at, valid_from, valid_to, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.RepoID, string(rec.Kind), string(rec.Status), rec.Summary, rec.Detail,
		rec.CommitSHA, rec.BranchHint, prep.pathsJSON, prep.symbolsJSON, prep.anchorsJSON,
		prep.tagsJSON, rec.SupersededBy, rec.Confidence, rec.AccessCount,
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
	return nil
}

// Insert validates and stores a new memory record atomically in records and records_fts.
func (s *Store) Insert(ctx context.Context, rec memory.Record) (memory.Record, error) {
	prep, err := prepareRecordForInsert(rec)
	if err != nil {
		return memory.Record{}, err
	}

	if err := execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if err := insertPreparedTx(ctx, tx, prep); err != nil {
			return err
		}
		return tx.Commit()
	}); err != nil {
		return memory.Record{}, err
	}
	return prep.rec, nil
}

// InsertAndSupersede atomically inserts rec and supersedes oldID within a single transaction.
// If oldID is empty, it behaves identically to Insert.
func (s *Store) InsertAndSupersede(ctx context.Context, rec memory.Record, oldID string) (memory.Record, error) {
	oldID = strings.TrimSpace(oldID)
	if oldID == "" {
		return s.Insert(ctx, rec)
	}
	prep, err := prepareRecordForInsert(rec)
	if err != nil {
		return memory.Record{}, err
	}
	if prep.rec.ID == oldID {
		return memory.Record{}, errors.New("a record cannot supersede itself")
	}
	if prep.rec.Status != memory.StatusActive {
		return memory.Record{}, fmt.Errorf("replacement record %s must be active (status=%s)", prep.rec.ID, prep.rec.Status)
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)

	if err := execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := getRecordTx(ctx, tx, prep.rec.RepoID, oldID); err != nil {
			return fmt.Errorf("old record %s: %w", oldID, err)
		}
		if err := insertPreparedTx(ctx, tx, prep); err != nil {
			return err
		}
		if err := supersedeTx(ctx, tx, prep.rec.RepoID, oldID, prep.rec.ID, nowStr); err != nil {
			return err
		}
		return tx.Commit()
	}); err != nil {
		return memory.Record{}, err
	}
	return prep.rec, nil
}

func getRecordTx(ctx context.Context, tx *sql.Tx, repoID, id string) (memory.Record, error) {
	row := tx.QueryRowContext(ctx, `SELECT `+selectRecordCols+` FROM records WHERE repo_id = ? AND id = ?`, repoID, id)
	rec, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return memory.Record{}, ErrNotFound
	}
	return rec, err
}

// Get retrieves a single record scoped strictly to repoID.
func (s *Store) Get(ctx context.Context, repoID, id string) (memory.Record, error) {
	var rec memory.Record
	err := s.execRead(ctx, func(db *sql.DB) error {
		row := db.QueryRowContext(ctx, `SELECT `+selectRecordCols+` FROM records WHERE repo_id = ? AND id = ?`, repoID, id)
		var e error
		rec, e = scanRecord(row)
		if errors.Is(e, sql.ErrNoRows) {
			return ErrNotFound
		}
		return e
	})
	if err != nil {
		return memory.Record{}, err
	}
	return rec, nil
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
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}

	var out []memory.Record
	err := s.execRead(ctx, func(db *sql.DB) error {
		out = nil
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			rec, err := scanRecord(rows)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func wouldCreateSupersedeCycleTx(ctx context.Context, tx *sql.Tx, repoID, oldID, newID string) (bool, error) {
	if oldID == newID {
		return true, nil
	}
	visited := map[string]bool{oldID: true}
	queue := []string{oldID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		rows, err := tx.QueryContext(ctx, `
			SELECT to_id FROM record_edges
			WHERE repo_id = ? AND from_id = ? AND relation = ? AND valid_to = ''`,
			repoID, cur, string(memory.RelSupersedes))
		if err != nil {
			return false, err
		}
		var next []string
		for rows.Next() {
			var target string
			if err := rows.Scan(&target); err != nil {
				_ = rows.Close()
				return false, err
			}
			if target == newID {
				_ = rows.Close()
				return true, nil
			}
			if !visited[target] {
				visited[target] = true
				next = append(next, target)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return false, err
		}
		_ = rows.Close()

		recRows, err := tx.QueryContext(ctx, `
			SELECT id FROM records WHERE repo_id = ? AND superseded_by = ?`,
			repoID, cur)
		if err != nil {
			return false, err
		}
		for recRows.Next() {
			var target string
			if err := recRows.Scan(&target); err != nil {
				_ = recRows.Close()
				return false, err
			}
			if target == newID {
				_ = recRows.Close()
				return true, nil
			}
			if !visited[target] {
				visited[target] = true
				next = append(next, target)
			}
		}
		if err := recRows.Err(); err != nil {
			_ = recRows.Close()
			return false, err
		}
		_ = recRows.Close()

		queue = append(queue, next...)
	}
	return false, nil
}

func supersedeTx(ctx context.Context, tx *sql.Tx, repoID, oldID, newID, nowStr string) error {
	if newID != "" {
		newRec, err := getRecordTx(ctx, tx, repoID, newID)
		if err != nil {
			return fmt.Errorf("replacement record %s: %w", newID, err)
		}
		if newRec.Status != memory.StatusActive {
			return fmt.Errorf("replacement record %s is not active (status=%s)", newID, newRec.Status)
		}
		cycle, err := wouldCreateSupersedeCycleTx(ctx, tx, repoID, oldID, newID)
		if err != nil {
			return err
		}
		if cycle {
			return fmt.Errorf("superseding %s with %s would create a cycle", oldID, newID)
		}
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE records
		SET status = ?, superseded_by = ?,
		    valid_to = CASE WHEN valid_to = '' THEN ? ELSE valid_to END,
		    updated_at = ?
		WHERE repo_id = ? AND id = ?`,
		string(memory.StatusSuperseded), newID, nowStr, nowStr, repoID, oldID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return fmt.Errorf("old record %s: %w", oldID, ErrNotFound)
	}

	// Invalidate any prior active supersedes edges pointing to oldID from other replacements.
	if _, err := tx.ExecContext(ctx, `
		UPDATE record_edges
		SET valid_to = ?
		WHERE repo_id = ? AND to_id = ? AND relation = ? AND valid_to = '' AND from_id <> ?`,
		nowStr, repoID, oldID, string(memory.RelSupersedes), newID); err != nil {
		return err
	}

	if newID != "" {
		eid, err := newPrefixedID("edg_")
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
			VALUES (?, ?, ?, ?, ?, '', ?, '', ?)
			ON CONFLICT(repo_id, from_id, to_id, relation) DO UPDATE SET
				valid_to = ''`,
			eid, repoID, newID, oldID, string(memory.RelSupersedes), nowStr, nowStr); err != nil {
			return err
		}
	}
	return nil
}

// Supersede marks oldID as superseded by newID inside repoID, closes oldID.valid_to if unset,
// invalidates superseded prior supersedes edges, and records a typed 'supersedes' edge from newID -> oldID.
func (s *Store) Supersede(ctx context.Context, repoID, oldID, newID string) error {
	if oldID == newID {
		return errors.New("a record cannot supersede itself")
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)

	return execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := getRecordTx(ctx, tx, repoID, oldID); err != nil {
			return fmt.Errorf("old record %s: %w", oldID, err)
		}
		if err := supersedeTx(ctx, tx, repoID, oldID, newID, nowStr); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// Archive transitions a record to archived status inside repoID and closes valid_to if unset.
func (s *Store) Archive(ctx context.Context, repoID, id string) error {
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	var res sql.Result
	err := execWithBusyRetry(ctx, func() error {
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
	if err := execWithBusyRetry(ctx, func() error {
		moved = 0
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		// Remove rows in oldRepoID that would collide with existing rows in newRepoID.
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM records_fts
			WHERE repo_id = ?
			  AND id IN (SELECT id FROM records_fts WHERE repo_id = ?)`,
			oldRepoID, newRepoID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM records
			WHERE repo_id = ?
			  AND id IN (SELECT id FROM records WHERE repo_id = ?)`,
			oldRepoID, newRepoID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM record_edges
			WHERE repo_id = ?
			  AND (
			      id IN (SELECT id FROM record_edges WHERE repo_id = ?)
			      OR EXISTS (
			          SELECT 1 FROM record_edges e2
			          WHERE e2.repo_id = ?
			            AND e2.from_id = record_edges.from_id
			            AND e2.to_id = record_edges.to_id
			            AND e2.relation = record_edges.relation
			      )
			  )`,
			oldRepoID, newRepoID, newRepoID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM record_vectors
			WHERE repo_id = ?
			  AND EXISTS (
			      SELECT 1 FROM record_vectors v2
			      WHERE v2.repo_id = ?
			        AND v2.record_id = record_vectors.record_id
			        AND v2.model = record_vectors.model
			  )`,
			oldRepoID, newRepoID); err != nil {
			return err
		}

		res, err := tx.ExecContext(ctx, `UPDATE records SET repo_id = ? WHERE repo_id = ?`, newRepoID, oldRepoID)
		if err != nil {
			return err
		}
		moved, _ = res.RowsAffected()

		// Migrate all satellite tables unconditionally so orphaned FTS/edge/vector rows are never left behind.
		for _, q := range []string{
			`UPDATE records_fts SET repo_id = ? WHERE repo_id = ?`,
			`UPDATE record_edges SET repo_id = ? WHERE repo_id = ?`,
			`UPDATE record_vectors SET repo_id = ? WHERE repo_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, newRepoID, oldRepoID); err != nil {
				return err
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
		normAnchors := make([]memory.SymbolAnchor, len(anchors))
		for i, anc := range anchors {
			if err := memory.ValidateRepoPath(anc.Path); err != nil {
				return memory.Record{}, fmt.Errorf("symbol anchor path %q: %w", anc.Path, err)
			}
			anc.Path = memory.NormalizePath(anc.Path)
			normAnchors[i] = anc
		}
		raw, err := json.Marshal(normAnchors)
		if err != nil {
			return memory.Record{}, err
		}
		anchorsArg = string(raw)
	}
	var res sql.Result
	err := execWithBusyRetry(ctx, func() error {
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
	if len(ids) == 0 || s.readOnly {
		// A read-only store must never attempt a write, not even the ignored access telemetry.
		return nil
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	return execWithBusyRetry(ctx, func() error {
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

// MergeLifecycle atomically applies last-write-wins updates when incoming.UpdatedAt > existing.UpdatedAt
// (at UTC second precision), preserving non-empty superseded_by/valid_to, merging metadata/anchors/content,
// syncing FTS5 (and invalidating stale vectors) on content changes, and upserting supersedes edges.
func (s *Store) MergeLifecycle(ctx context.Context, repoID string, incoming memory.Record) (bool, error) {
	inUpdated := incoming.UpdatedAt.UTC().Truncate(time.Second)
	if inUpdated.IsZero() {
		return false, nil
	}
	inUpdatedStr := inUpdated.Format(time.RFC3339)

	if incoming.Confidence != 0 {
		if math.IsNaN(incoming.Confidence) || math.IsInf(incoming.Confidence, 0) || incoming.Confidence < 0 || incoming.Confidence > 1 {
			return false, errors.New("confidence must be within [0, 1]")
		}
	}
	var inPaths []string
	if len(incoming.PathGlobs) > 0 {
		for _, p := range incoming.PathGlobs {
			if err := memory.ValidateRepoPath(p); err != nil {
				return false, fmt.Errorf("path glob %q: %w", p, err)
			}
		}
		inPaths = memory.NormalizeList(incoming.PathGlobs, true)
	}
	var inAnchors []memory.SymbolAnchor
	hasInAnchors := incoming.SymbolAnchors != nil
	if hasInAnchors {
		inAnchors = make([]memory.SymbolAnchor, len(incoming.SymbolAnchors))
		for i, anc := range incoming.SymbolAnchors {
			if err := memory.ValidateRepoPath(anc.Path); err != nil {
				return false, fmt.Errorf("symbol anchor path %q: %w", anc.Path, err)
			}
			anc.Path = memory.NormalizePath(anc.Path)
			inAnchors[i] = anc
		}
	}

	var updated bool
	err := execWithBusyRetry(ctx, func() error {
		updated = false
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		existing, err := getRecordTx(ctx, tx, repoID, incoming.ID)
		if err != nil {
			return err
		}
		exUpdated := existing.UpdatedAt.UTC().Truncate(time.Second)
		if !inUpdated.After(exUpdated) {
			return nil
		}

		kind := incoming.Kind
		if !kind.Valid() {
			kind = existing.Kind
		}
		status := incoming.Status
		if !status.Valid() {
			status = existing.Status
		}
		summary := existing.Summary
		hasSummary := strings.TrimSpace(incoming.Summary) != ""
		if hasSummary {
			summary = incoming.Summary
		}
		detail := existing.Detail
		if hasSummary || incoming.Detail != "" {
			detail = incoming.Detail
		}
		commitSHA := incoming.CommitSHA
		if strings.TrimSpace(commitSHA) == "" {
			commitSHA = existing.CommitSHA
		}
		branchHint := incoming.BranchHint
		if strings.TrimSpace(branchHint) == "" {
			branchHint = existing.BranchHint
		}
		pathGlobs := existing.PathGlobs
		if len(inPaths) > 0 {
			pathGlobs = inPaths
		}
		symbols := existing.Symbols
		if incoming.Symbols != nil {
			symbols = memory.NormalizeList(incoming.Symbols, false)
		}
		anchors := existing.SymbolAnchors
		if hasInAnchors {
			anchors = inAnchors
		} else if incoming.Symbols != nil && len(symbols) == 0 {
			anchors = []memory.SymbolAnchor{}
		}
		tags := existing.Tags
		if incoming.Tags != nil {
			tags = memory.NormalizeList(incoming.Tags, false)
		}
		supersededBy := strings.TrimSpace(incoming.SupersededBy)
		if supersededBy == "" {
			supersededBy = existing.SupersededBy
		}
		confidence := existing.EffectiveConfidence()
		if incoming.Confidence > 0 {
			confidence = incoming.Confidence
		}
		validFrom := existing.ValidFrom
		if !incoming.ValidFrom.IsZero() {
			validFrom = incoming.ValidFrom.UTC().Truncate(time.Second)
		}
		validTo := existing.ValidTo
		if !incoming.ValidTo.IsZero() {
			validTo = incoming.ValidTo.UTC().Truncate(time.Second)
		} else if validTo.IsZero() && (status == memory.StatusArchived || status == memory.StatusSuperseded) {
			validTo = inUpdated
		}
		// Reject cyclic superseded_by for any non-active status and for any explicit incoming
		// superseded_by even when reactivating to active with a non-zero ValidTo.
		if supersededBy != "" && (status != memory.StatusActive || strings.TrimSpace(incoming.SupersededBy) != "") {
			cycle, err := wouldCreateSupersedeCycleTx(ctx, tx, repoID, incoming.ID, supersededBy)
			if err != nil {
				return err
			}
			if cycle {
				return fmt.Errorf("superseding %s with %s would create a cycle", incoming.ID, supersededBy)
			}
		}
		if status == memory.StatusActive {
			supersededBy = ""
			if incoming.ValidTo.IsZero() {
				validTo = time.Time{}
			}
		}

		pathsJSON, err := json.Marshal(nonNilSlice(pathGlobs))
		if err != nil {
			return err
		}
		symbolsJSON, err := json.Marshal(nonNilSlice(symbols))
		if err != nil {
			return err
		}
		if anchors == nil {
			anchors = []memory.SymbolAnchor{}
		}
		anchorsJSON, err := json.Marshal(anchors)
		if err != nil {
			return err
		}
		tagsJSON, err := json.Marshal(nonNilSlice(tags))
		if err != nil {
			return err
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE records
			SET kind = ?, status = ?, summary = ?, detail = ?, commit_sha = ?, branch_hint = ?,
			    path_globs_json = ?, symbols_json = ?, symbol_anchors_json = ?, tags_json = ?,
			    superseded_by = ?, confidence = ?, valid_from = ?, valid_to = ?, updated_at = ?
			WHERE repo_id = ? AND id = ? AND updated_at < ?`,
			string(kind), string(status), summary, detail, commitSHA, branchHint,
			string(pathsJSON), string(symbolsJSON), string(anchorsJSON), string(tagsJSON),
			supersededBy, confidence, formatTimeOpt(validFrom), formatTimeOpt(validTo), inUpdatedStr,
			repoID, incoming.ID, inUpdatedStr)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return nil
		}

		contentChanged := summary != existing.Summary ||
			detail != existing.Detail ||
			!reflect.DeepEqual(nonNilSlice(pathGlobs), nonNilSlice(existing.PathGlobs)) ||
			!reflect.DeepEqual(nonNilSlice(symbols), nonNilSlice(existing.Symbols)) ||
			!reflect.DeepEqual(nonNilSlice(tags), nonNilSlice(existing.Tags))
		if contentChanged {
			if _, err := tx.ExecContext(ctx, `DELETE FROM records_fts WHERE repo_id = ? AND id = ?`, repoID, incoming.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO records_fts (id, repo_id, summary, detail, paths, symbols, tags)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				incoming.ID, repoID, summary, detail,
				strings.Join(pathGlobs, " "),
				strings.Join(symbols, " "),
				strings.Join(tags, " "),
			); err != nil {
				return err
			}
			// Invalidate stale vectors so backfill/re-embedding reflects updated content.
			if _, err := tx.ExecContext(ctx, `DELETE FROM record_vectors WHERE repo_id = ? AND record_id = ?`, repoID, incoming.ID); err != nil {
				return err
			}
		}

		if status == memory.StatusActive || supersededBy == "" {
			if _, err := tx.ExecContext(ctx, `
				UPDATE record_edges
				SET valid_to = ?
				WHERE repo_id = ? AND to_id = ? AND relation = ? AND valid_to = ''`,
				inUpdatedStr, repoID, incoming.ID, string(memory.RelSupersedes)); err != nil {
				return err
			}
		} else if supersededBy != incoming.ID {
			if _, err := tx.ExecContext(ctx, `
				UPDATE record_edges
				SET valid_to = ?
				WHERE repo_id = ? AND to_id = ? AND relation = ? AND valid_to = '' AND from_id <> ?`,
				inUpdatedStr, repoID, incoming.ID, string(memory.RelSupersedes), supersededBy); err != nil {
				return err
			}
			if _, err := getRecordTx(ctx, tx, repoID, supersededBy); err == nil {
				eid, err := newPrefixedID("edg_")
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
					VALUES (?, ?, ?, ?, ?, '', ?, '', ?)
					ON CONFLICT(repo_id, from_id, to_id, relation) DO UPDATE SET
						valid_to = ''`,
					eid, repoID, supersededBy, incoming.ID, string(memory.RelSupersedes), inUpdatedStr, inUpdatedStr); err != nil {
					return err
				}
			}
		}

		if err := tx.Commit(); err != nil {
			return err
		}
		updated = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

// AddEdge persists a typed directed bi-temporal relationship between two existing records in repoID
// and returns the actual persisted row (preserving invalidation timestamps on conflict).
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
	} else {
		e.CreatedAt = e.CreatedAt.UTC().Truncate(time.Second)
	}
	if e.ValidFrom.IsZero() {
		e.ValidFrom = e.CreatedAt
	} else {
		e.ValidFrom = e.ValidFrom.UTC().Truncate(time.Second)
	}
	if !e.ValidTo.IsZero() {
		e.ValidTo = e.ValidTo.UTC().Truncate(time.Second)
	}

	var persisted memory.Edge
	err := execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := getRecordTx(ctx, tx, e.RepoID, e.FromID); err != nil {
			return fmt.Errorf("from_id %s: %w", e.FromID, err)
		}
		if _, err := getRecordTx(ctx, tx, e.RepoID, e.ToID); err != nil {
			return fmt.Errorf("to_id %s: %w", e.ToID, err)
		}

		row := tx.QueryRowContext(ctx, `
			INSERT INTO record_edges (id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repo_id, from_id, to_id, relation) DO UPDATE SET
				note = CASE WHEN excluded.note <> '' THEN excluded.note ELSE record_edges.note END,
				valid_to = CASE WHEN excluded.valid_to <> '' THEN excluded.valid_to ELSE record_edges.valid_to END
			RETURNING id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at`,
			e.ID, e.RepoID, e.FromID, e.ToID, string(e.Relation), e.Note,
			e.ValidFrom.Format(time.RFC3339), formatTimeOpt(e.ValidTo), e.CreatedAt.Format(time.RFC3339))
		got, err := scanEdgeRow(row)
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		persisted = got
		return nil
	})
	if err != nil {
		return memory.Edge{}, err
	}
	return persisted, nil
}

// EdgesFor returns all outgoing and incoming edges touching record id inside repoID.
func (s *Store) EdgesFor(ctx context.Context, repoID, id string, includeInvalidated bool) ([]memory.Edge, error) {
	q := `SELECT id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
	      FROM record_edges WHERE repo_id = ? AND (from_id = ? OR to_id = ?)`
	if !includeInvalidated {
		q += ` AND valid_to = ''`
	}
	q += ` ORDER BY created_at DESC`

	var out []memory.Edge
	err := s.execRead(ctx, func(db *sql.DB) error {
		out = nil
		rows, err := db.QueryContext(ctx, q, repoID, id, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = scanEdges(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListEdges returns all edges belonging to repoID.
func (s *Store) ListEdges(ctx context.Context, repoID string) ([]memory.Edge, error) {
	var out []memory.Edge
	err := s.execRead(ctx, func(db *sql.DB) error {
		out = nil
		rows, err := db.QueryContext(ctx, `
			SELECT id, repo_id, from_id, to_id, relation, note, valid_from, valid_to, created_at
			FROM record_edges WHERE repo_id = ? ORDER BY created_at ASC`, repoID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = scanEdges(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GraphNeighborhood performs bounded BFS around rootID returning connected nodes and valid edges.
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
	edges := make([]memory.Edge, 0)

	frontier := []string{rootID}
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, cur := range frontier {
			es, err := s.EdgesFor(ctx, repoID, cur, false)
			if err != nil {
				return nil, nil, err
			}
			for _, e := range es {
				neighbor := e.ToID
				if neighbor == cur {
					neighbor = e.FromID
				}
				if !visited[neighbor] {
					rec, err := s.Get(ctx, repoID, neighbor)
					if errors.Is(err, ErrNotFound) {
						continue
					}
					if err != nil {
						return nil, nil, err
					}
					visited[neighbor] = true
					nodes = append(nodes, rec)
					next = append(next, neighbor)
				}
				if !edgeSeen[e.ID] {
					edgeSeen[e.ID] = true
					edges = append(edges, e)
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

	if opts.AnchorID != "" {
		idx := -1
		for i, r := range filtered {
			if r.ID == opts.AnchorID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, ErrNotFound
		}
		before := opts.Before
		if opts.BeforeSet {
			if before < 0 {
				return nil, errors.New("timeline before must be >= 0")
			}
		} else if before <= 0 {
			before = 3
		}
		after := opts.After
		if opts.AfterSet {
			if after < 0 {
				return nil, errors.New("timeline after must be >= 0")
			}
		} else if after <= 0 {
			after = 3
		}

		// Overflow-safe window bounds even when before/after approach math.MaxInt.
		start := 0
		if before < idx {
			start = idx - before
		}
		end := len(filtered)
		if after < len(filtered)-idx-1 {
			end = idx + after + 1
		}
		window := filtered[start:end]
		if opts.Limit > 0 && len(window) > opts.Limit {
			anchorPos := idx - start
			keepBefore := (opts.Limit - 1) / 2
			keepAfter := opts.Limit - 1 - keepBefore
			wStart := anchorPos - keepBefore
			wEnd := anchorPos + keepAfter + 1
			if wStart < 0 {
				wEnd += -wStart
				wStart = 0
			}
			if wEnd > len(window) {
				wStart -= wEnd - len(window)
				wEnd = len(window)
				if wStart < 0 {
					wStart = 0
				}
			}
			window = window[wStart:wEnd]
		}
		return window, nil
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

// PutVector stores a packed L2-normalized dense vector for (repoID, recordID, model).
// Returns ErrNotFound if recordID does not belong to repoID.
func (s *Store) PutVector(ctx context.Context, repoID, recordID, model string, vec []float32) error {
	if len(vec) == 0 || strings.TrimSpace(model) == "" {
		return nil
	}
	if strings.TrimSpace(repoID) == "" || strings.TrimSpace(recordID) == "" {
		return errors.New("repo_id and record_id are required")
	}
	for _, x := range vec {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return errors.New("vector contains non-finite value")
		}
	}
	nowStr := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	blob := embed.PackFloat32(vec)
	return execWithBusyRetry(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM records WHERE repo_id = ? AND id = ?`, repoID, recordID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO record_vectors (record_id, repo_id, model, dims, vector, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(repo_id, record_id, model) DO UPDATE SET
				dims = excluded.dims,
				vector = excluded.vector,
				updated_at = excluded.updated_at`,
			recordID, repoID, model, len(vec), blob, nowStr); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// ListVectors loads all stored vectors for repoID matching model.
func (s *Store) ListVectors(ctx context.Context, repoID, model string) (map[string][]float32, error) {
	out := make(map[string][]float32)
	if model == "" {
		return out, nil
	}
	err := s.execRead(ctx, func(db *sql.DB) error {
		clear(out)
		rows, err := db.QueryContext(ctx, `
			SELECT record_id, vector FROM record_vectors WHERE repo_id = ? AND model = ?`, repoID, model)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var blob []byte
			if err := rows.Scan(&id, &blob); err != nil {
				return err
			}
			vec, err := embed.UnpackFloat32(blob)
			if err != nil {
				return fmt.Errorf("unpack vector for %s: %w", id, err)
			}
			out[id] = vec
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListMissingVectorRecords returns records in repoID lacking an embedding for model.
func (s *Store) ListMissingVectorRecords(ctx context.Context, repoID, model string) ([]memory.Record, error) {
	var out []memory.Record
	err := s.execRead(ctx, func(db *sql.DB) error {
		out = nil
		rows, err := db.QueryContext(ctx, `
			SELECT `+selectRecordCols+`
			FROM records r
			WHERE r.repo_id = ?
			  AND NOT EXISTS (
			      SELECT 1 FROM record_vectors v
			      WHERE v.repo_id = r.repo_id AND v.record_id = r.id AND v.model = ?
			  )`, repoID, model)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, err := scanRecord(rows)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RebuildFTS repopulates records_fts atomically from the authoritative records table.
func (s *Store) RebuildFTS(ctx context.Context) (int, error) {
	var rebuilt int
	err := execWithBusyRetry(ctx, func() error {
		rebuilt = 0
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
				_ = rows.Close()
				return err
			}
			recs = append(recs, r)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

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
	err := execWithBusyRetry(ctx, func() error {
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

// CheckIntegrity audits SQLite integrity, file/dir/sidecar permissions, FTS5 parity, orphan edges, and vectors.
func (s *Store) CheckIntegrity(ctx context.Context, repoID, vectorModel string) (IntegrityReport, error) {
	var rep IntegrityReport
	err := s.execRead(ctx, func(db *sql.DB) error {
		rep = IntegrityReport{}

		// Scan ALL rows of PRAGMA integrity_check.
		icRows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
		if err != nil {
			return fmt.Errorf("pragma integrity_check: %w", err)
		}
		var icMsgs []string
		for icRows.Next() {
			var line string
			if err := icRows.Scan(&line); err != nil {
				_ = icRows.Close()
				return fmt.Errorf("scan integrity_check: %w", err)
			}
			icMsgs = append(icMsgs, line)
		}
		if err := icRows.Err(); err != nil {
			_ = icRows.Close()
			return fmt.Errorf("iterate integrity_check: %w", err)
		}
		_ = icRows.Close()
		rep.IntegrityMessage = strings.Join(icMsgs, "; ")
		rep.SQLiteIntegrityOK = len(icMsgs) == 1 && strings.EqualFold(strings.TrimSpace(icMsgs[0]), "ok")

		if err := db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&rep.SchemaVersion); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read schema_version: %w", err)
		}

		if info, err := os.Stat(filepath.Dir(s.path)); err == nil && info.Mode().Perm() == 0o700 {
			rep.DirModeOK = true
		}
		dbModeOK := false
		if info, err := os.Stat(s.path); err == nil && info.Mode().Perm() == 0o600 {
			dbModeOK = true
		}
		sidecarsOK := true
		for _, suffix := range []string{"-wal", "-shm"} {
			if info, err := os.Stat(s.path + suffix); err == nil {
				if info.Mode().Perm() != 0o600 {
					sidecarsOK = false
				}
			} else if !os.IsNotExist(err) {
				sidecarsOK = false
			}
		}
		rep.SidecarModeOK = sidecarsOK
		rep.FileModeOK = dbModeOK && sidecarsOK

		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE repo_id = ?`, repoID).Scan(&rep.RecordCount); err != nil {
			return fmt.Errorf("count records: %w", err)
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records_fts WHERE repo_id = ?`, repoID).Scan(&rep.FTSCount); err != nil {
			return fmt.Errorf("count records_fts: %w", err)
		}
		var ftsDistinct, missingInFTS, extraInFTS, driftedInFTS int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT id) FROM records_fts WHERE repo_id = ?`, repoID).Scan(&ftsDistinct); err != nil {
			return fmt.Errorf("count distinct records_fts: %w", err)
		}
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM records r
			WHERE r.repo_id = ?
			  AND NOT EXISTS (SELECT 1 FROM records_fts f WHERE f.repo_id = r.repo_id AND f.id = r.id)`,
			repoID).Scan(&missingInFTS); err != nil {
			return fmt.Errorf("count missing fts rows: %w", err)
		}
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM records_fts f
			WHERE f.repo_id = ?
			  AND NOT EXISTS (SELECT 1 FROM records r WHERE r.repo_id = f.repo_id AND r.id = f.id)`,
			repoID).Scan(&extraInFTS); err != nil {
			return fmt.Errorf("count extra fts rows: %w", err)
		}
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM records r
			JOIN records_fts f ON f.repo_id = r.repo_id AND f.id = r.id
			WHERE r.repo_id = ?
			  AND (f.summary <> r.summary OR f.detail <> r.detail)`,
			repoID).Scan(&driftedInFTS); err != nil {
			return fmt.Errorf("count drifted fts rows: %w", err)
		}

		ftsIntegrityOK := true
		if !s.readOnly {
			if _, err := db.ExecContext(ctx, `INSERT INTO records_fts(records_fts) VALUES('integrity-check')`); err != nil {
				if isBusyError(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
				ftsIntegrityOK = false
			}
		}
		rep.FTSInSync = rep.RecordCount == rep.FTSCount &&
			ftsDistinct == rep.RecordCount &&
			missingInFTS == 0 &&
			extraInFTS == 0 &&
			driftedInFTS == 0 &&
			ftsIntegrityOK

		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_edges WHERE repo_id = ?`, repoID).Scan(&rep.EdgeCount); err != nil {
			return fmt.Errorf("count record_edges: %w", err)
		}
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM record_edges
			WHERE repo_id = ?
			  AND (from_id NOT IN (SELECT id FROM records WHERE repo_id = ?)
			       OR to_id NOT IN (SELECT id FROM records WHERE repo_id = ?))`,
			repoID, repoID, repoID).Scan(&rep.OrphanEdgeCount); err != nil {
			return fmt.Errorf("count orphan edges: %w", err)
		}
		if vectorModel != "" {
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_vectors WHERE repo_id = ? AND model = ?`, repoID, vectorModel).Scan(&rep.VectorCount); err != nil {
				return fmt.Errorf("count record_vectors: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return IntegrityReport{}, err
	}
	return rep, nil
}

// RepairPermissions enforces 0700 on dedicated managed engram directories (never shared/system dirs)
// and 0600 on the SQLite file and any present -wal/-shm sidecars.
func (s *Store) RepairPermissions() error {
	dir := filepath.Dir(s.path)
	if s.managedDir && !isSharedOrSystemDir(dir) {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod store dir: %w", err)
		}
	}
	if err := os.Chmod(s.path, 0o600); err != nil {
		return fmt.Errorf("chmod sqlite db: %w", err)
	}
	return chmodSidecars(s.path, 0o600)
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

	now := time.Now().UTC()
	refTime := now
	if !opts.AsOf.IsZero() {
		refTime = opts.AsOf.UTC()
	}

	candidates := make([]memory.Record, 0, len(rawCandidates))
	recByID := make(map[string]memory.Record, len(rawCandidates))
	for _, r := range rawCandidates {
		if !opts.AsOf.IsZero() {
			if !r.ValidAt(opts.AsOf) {
				continue
			}
		} else if !opts.IncludeInactive {
			if !r.ValidAt(now) {
				continue
			}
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
	ftsScores, err := s.queryFTS(ctx, repoID, query)
	if err != nil {
		return nil, err
	}

	var vecMap map[string][]float32
	if len(opts.QueryVector) > 0 && opts.VectorModel != "" {
		vecMap, err = s.ListVectors(ctx, repoID, opts.VectorModel)
		if err != nil {
			return nil, err
		}
	}

	var pathRanks, lexRanks, vecRanks []rankItem
	matchedPathsByID := make(map[string][]string)
	hasStructuralFilter := len(targetPaths) > 0 || len(targetSymbols) > 0
	hasQueryVector := len(opts.QueryVector) > 0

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

		if hasQueryVector {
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
		includeInvalidated := !opts.AsOf.IsZero()
		seedIDs := collectTopSeeds(pathRanks, lexRanks, vecRanks, 5)
		for _, seed := range seedIDs {
			edges, err := s.EdgesFor(ctx, repoID, seed, includeInvalidated)
			if err != nil {
				return nil, err
			}
			for _, e := range edges {
				if e.Relation == memory.RelSupersedes {
					continue
				}
				if !opts.AsOf.IsZero() {
					if !e.ValidAt(opts.AsOf) {
						continue
					}
				} else if !opts.IncludeInactive {
					if !e.ValidAt(now) {
						continue
					}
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

		// Filter out completely unmatched records when the caller supplied a query, vector, or structural filter.
		if (hasStructuralFilter || query != "" || hasQueryVector) && len(channels) == 0 {
			continue
		}

		// Scale RRF into a human-legible score (0..10 range) and fold in engineering priors.
		total := rrf * 180.0
		total += kindWeight(rec.Kind, rec.BranchHint, opts.Branch)
		total *= 0.7 + 0.3*rec.EffectiveConfidence()
		if rec.AccessCount > 0 {
			total += math.Min(0.45, 0.15*math.Log1p(float64(rec.AccessCount)))
		}
		ageDays := math.Max(0, refTime.Sub(rec.CreatedAt).Hours()/24.0)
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

func (s *Store) queryFTS(ctx context.Context, repoID, query string) (map[string]float64, error) {
	out := make(map[string]float64)
	ftsExpr := buildFTSQuery(query)
	if ftsExpr == "" {
		return out, nil
	}
	err := s.execRead(ctx, func(db *sql.DB) error {
		clear(out)
		rows, err := db.QueryContext(ctx, `
			SELECT id, bm25(records_fts, 0.0, 0.0, 4.0, 1.5, 2.0, 2.5, 1.5) AS rank
			FROM records_fts
			WHERE repo_id = ? AND records_fts MATCH ?`, repoID, ftsExpr)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var rank float64
			if err := rows.Scan(&id, &rank); err != nil {
				return err
			}
			mag := math.Abs(rank)
			if math.IsNaN(mag) || math.IsInf(mag, 0) {
				mag = 0
			}
			// FTS5 bm25() is negative where larger |rank| = stronger match; map monotonically into [3.0, 7.0).
			score := 3.0 + 4.0*(mag/(1.0+mag))
			if prev, exists := out[id]; !exists || score > prev {
				out[id] = score
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("fts query: %w", err)
	}
	return out, nil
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
	if glob == "**" {
		return true, 0.8
	}
	if !strings.ContainsAny(glob, "*?[{") {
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
	staticPrefix := glob
	if idx := strings.IndexAny(glob, "*?[{"); idx >= 0 {
		staticPrefix = glob[:idx]
	}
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
	if err := json.Unmarshal([]byte(pathsJSON), &rec.PathGlobs); err != nil {
		return memory.Record{}, fmt.Errorf("decode path_globs_json for %s: %w", rec.ID, err)
	}
	if err := json.Unmarshal([]byte(symbolsJSON), &rec.Symbols); err != nil {
		return memory.Record{}, fmt.Errorf("decode symbols_json for %s: %w", rec.ID, err)
	}
	if err := json.Unmarshal([]byte(anchorsJSON), &rec.SymbolAnchors); err != nil {
		return memory.Record{}, fmt.Errorf("decode symbol_anchors_json for %s: %w", rec.ID, err)
	}
	if err := json.Unmarshal([]byte(tagsJSON), &rec.Tags); err != nil {
		return memory.Record{}, fmt.Errorf("decode tags_json for %s: %w", rec.ID, err)
	}
	if rec.LastRecalledAt, err = parseTimeOpt(lastRecalledStr); err != nil {
		return memory.Record{}, fmt.Errorf("decode last_recalled_at for %s: %w", rec.ID, err)
	}
	if rec.ValidFrom, err = parseTimeOpt(validFromStr); err != nil {
		return memory.Record{}, fmt.Errorf("decode valid_from for %s: %w", rec.ID, err)
	}
	if rec.ValidTo, err = parseTimeOpt(validToStr); err != nil {
		return memory.Record{}, fmt.Errorf("decode valid_to for %s: %w", rec.ID, err)
	}
	if rec.CreatedAt, err = parseTimeOpt(createdStr); err != nil {
		return memory.Record{}, fmt.Errorf("decode created_at for %s: %w", rec.ID, err)
	}
	if rec.UpdatedAt, err = parseTimeOpt(updatedStr); err != nil {
		return memory.Record{}, fmt.Errorf("decode updated_at for %s: %w", rec.ID, err)
	}
	return rec, nil
}

func scanEdgeRow(rs rowScanner) (memory.Edge, error) {
	var e memory.Edge
	var rel, vfStr, vtStr, crStr string
	if err := rs.Scan(&e.ID, &e.RepoID, &e.FromID, &e.ToID, &rel, &e.Note, &vfStr, &vtStr, &crStr); err != nil {
		return memory.Edge{}, err
	}
	e.Relation = memory.Relation(rel)
	var err error
	if e.ValidFrom, err = parseTimeOpt(vfStr); err != nil {
		return memory.Edge{}, fmt.Errorf("decode edge valid_from for %s: %w", e.ID, err)
	}
	if e.ValidTo, err = parseTimeOpt(vtStr); err != nil {
		return memory.Edge{}, fmt.Errorf("decode edge valid_to for %s: %w", e.ID, err)
	}
	if e.CreatedAt, err = parseTimeOpt(crStr); err != nil {
		return memory.Edge{}, fmt.Errorf("decode edge created_at for %s: %w", e.ID, err)
	}
	return e, nil
}

func scanEdges(rows *sql.Rows) ([]memory.Edge, error) {
	var out []memory.Edge
	for rows.Next() {
		e, err := scanEdgeRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func formatTimeOpt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func parseTimeOpt(s string) (time.Time, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp %q: %w", s, err)
	}
	return t, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
