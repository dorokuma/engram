package gitctx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dorokuma/engram/internal/memory"
)

const (
	LedgerRelPath  = ".engram/ledger.jsonl"
	MaxLedgerBytes = 16 << 20 // 16 MiB
)

// DiffFiles returns repository-relative files changed in staged index, against baseRef, or in working tree.
func DiffFiles(ctx context.Context, worktreeRoot string, staged bool, baseRef string) ([]string, error) {
	if staged {
		out, err := gitRunRaw(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--cached", "--name-only", "-z")
		if err != nil {
			return nil, err
		}
		return parseNulPaths(out), nil
	}
	if strings.TrimSpace(baseRef) != "" {
		baseSHA, err := ResolveCommitRef(ctx, worktreeRoot, baseRef)
		if err != nil {
			return nil, err
		}
		headSHA, err := ResolveCommitRef(ctx, worktreeRoot, "HEAD")
		if err != nil {
			return nil, err
		}
		out, err := gitRunRaw(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--end-of-options", baseSHA+"..."+headSHA, "--")
		if err != nil {
			out, err = gitRunRaw(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--end-of-options", baseSHA+".."+headSHA, "--")
			if err != nil {
				return nil, err
			}
		}
		return parseNulPaths(out), nil
	}
	return ChangedFiles(ctx, worktreeRoot)
}

var (
	hunkFuncRe   = regexp.MustCompile(`@@[^@]+@@\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+|(?:async\s+)?def\s+|class\s+|(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface|type)\s+|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*|(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+(?:"[^"]*"\s+)?)?(?:fn|struct|enum|trait)\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)
	changedSymRe = regexp.MustCompile(`^[+-]\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+|(?:async\s+)?def\s+|class\s+|(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface|type)\s+|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*|(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+(?:"[^"]*"\s+)?)?(?:fn|struct|enum|trait)\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)
	plainSymRe   = regexp.MustCompile(`^\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+|(?:async\s+)?def\s+|class\s+|(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface|type)\s+|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*|(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+(?:"[^"]*"\s+)?)?(?:fn|struct|enum|trait)\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)
)

// DiffChangedSymbols extracts function/type/class symbol names touched in the active diff.
func DiffChangedSymbols(ctx context.Context, worktreeRoot string, staged bool, baseRef string) []string {
	var outputs []string
	var includeUntracked bool
	switch {
	case staged:
		if out, err := gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--cached", "-U0", "--"); err == nil && out != "" {
			outputs = append(outputs, out)
		}
	case strings.TrimSpace(baseRef) != "":
		baseSHA, err := ResolveCommitRef(ctx, worktreeRoot, baseRef)
		if err != nil {
			return nil
		}
		headSHA, err := ResolveCommitRef(ctx, worktreeRoot, "HEAD")
		if err != nil {
			return nil
		}
		out, err := gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "-U0", "--end-of-options", baseSHA+"..."+headSHA, "--")
		if err != nil {
			out, err = gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "-U0", "--end-of-options", baseSHA+".."+headSHA, "--")
		}
		if err == nil && out != "" {
			outputs = append(outputs, out)
		}
	default:
		includeUntracked = true
		if headSHA, err := ResolveCommitRef(ctx, worktreeRoot, "HEAD"); err == nil {
			if out, err := gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "-U0", "--end-of-options", headSHA, "--"); err == nil && out != "" {
				outputs = append(outputs, out)
			}
		} else {
			// Unborn repository fallback: inspect staged and unstaged diffs directly.
			if out, err := gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--cached", "-U0", "--"); err == nil && out != "" {
				outputs = append(outputs, out)
			}
			if out, err := gitRun(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "-U0", "--"); err == nil && out != "" {
				outputs = append(outputs, out)
			}
		}
	}

	var syms []string
	for _, out := range outputs {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "@@") {
				if m := hunkFuncRe.FindStringSubmatch(line); len(m) >= 2 {
					syms = append(syms, m[1])
				}
			} else if (strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++")) ||
				(strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---")) {
				if m := changedSymRe.FindStringSubmatch(line); len(m) >= 2 {
					syms = append(syms, m[1])
				}
			}
		}
	}
	if includeUntracked {
		syms = append(syms, scanUntrackedSymbols(ctx, worktreeRoot)...)
	}
	return memory.NormalizeList(syms, false)
}

func scanUntrackedSymbols(ctx context.Context, worktreeRoot string) []string {
	raw, err := gitRunRaw(ctx, worktreeRoot, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil || len(raw) == 0 {
		return nil
	}
	rootReal, err := resolveRealDir(worktreeRoot)
	if err != nil {
		return nil
	}
	const (
		maxUntrackedFiles = 50
		maxUntrackedBytes = 512 << 10 // 512 KiB
	)
	var syms []string
	scanned := 0
	for _, rel := range splitNulNonEmpty(raw) {
		if scanned >= maxUntrackedFiles {
			break
		}
		if !isCodeSourceExt(rel) {
			continue
		}
		relFS := filepath.FromSlash(rel)
		if !filepath.IsLocal(relFS) {
			continue
		}
		candidate := filepath.Join(rootReal, relFS)
		fi, err := os.Lstat(candidate)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxUntrackedBytes {
			continue
		}
		evalPath, err := filepath.EvalSymlinks(candidate)
		if err != nil || !isWithinDir(rootReal, evalPath) {
			continue
		}
		f, err := os.Open(evalPath)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxUntrackedBytes+1))
		_ = f.Close()
		if readErr != nil || int64(len(data)) > maxUntrackedBytes {
			continue
		}
		scanned++
		for _, line := range strings.Split(string(data), "\n") {
			if m := plainSymRe.FindStringSubmatch(line); len(m) >= 2 {
				syms = append(syms, m[1])
			}
		}
	}
	return syms
}

func isCodeSourceExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".sh", ".bash":
		return true
	default:
		return false
	}
}

// WriteLedgerFile atomically writes a redacted JSONL ledger into .engram/ledger.jsonl,
// rejecting symlinks and preventing concurrent temp-file races.
func WriteLedgerFile(worktreeRoot string, payload []byte) (string, error) {
	rootReal, err := resolveRealDir(worktreeRoot)
	if err != nil {
		return "", fmt.Errorf("resolve worktree root: %w", err)
	}
	dir := filepath.Join(rootReal, ".engram")
	fi, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		if mkErr := os.Mkdir(dir, 0o755); mkErr != nil && !os.IsExist(mkErr) {
			return "", mkErr
		}
		fi, err = os.Lstat(dir)
		if err != nil {
			return "", err
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New(".engram must not be a symlink")
	}
	if !fi.IsDir() {
		return "", errors.New(".engram exists and is not a directory")
	}
	evalDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if !isWithinDir(rootReal, evalDir) {
		return "", errors.New(".engram escapes worktree root")
	}

	full := filepath.Join(evalDir, "ledger.jsonl")
	if st, err := os.Lstat(full); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return "", errors.New(".engram/ledger.jsonl must not be a symlink")
		}
		if !st.Mode().IsRegular() {
			return "", errors.New(".engram/ledger.jsonl must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}

	tmp, err := os.CreateTemp(evalDir, ".ledger-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	if st, err := os.Lstat(full); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return "", errors.New(".engram/ledger.jsonl became a symlink before rename")
		}
		if !st.Mode().IsRegular() {
			return "", errors.New(".engram/ledger.jsonl is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}

	if err := os.Rename(tmpPath, full); err != nil {
		return "", err
	}
	committed = true
	return full, nil
}

// ReadLedgerFile reads .engram/ledger.jsonl if present, rejecting symlinks, non-regular
// files, escapes outside worktreeRoot, and files larger than MaxLedgerBytes (16 MiB).
func ReadLedgerFile(worktreeRoot string) ([]byte, error) {
	rootReal, err := resolveRealDir(worktreeRoot)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(rootReal, ".engram")
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New(".engram must not be a symlink")
	}
	if !dirInfo.IsDir() {
		return nil, errors.New(".engram is not a directory")
	}
	evalDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if !isWithinDir(rootReal, evalDir) {
		return nil, errors.New(".engram escapes worktree root")
	}

	full := filepath.Join(evalDir, "ledger.jsonl")
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New(".engram/ledger.jsonl must not be a symlink")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New(".engram/ledger.jsonl must be a regular file")
	}
	if fi.Size() > MaxLedgerBytes {
		return nil, fmt.Errorf(".engram/ledger.jsonl exceeds maximum size (%d bytes)", MaxLedgerBytes)
	}
	evalFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, err
	}
	if !isWithinDir(rootReal, evalFull) {
		return nil, errors.New(".engram/ledger.jsonl escapes worktree root")
	}

	f, err := os.Open(evalFull)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New(".engram/ledger.jsonl must be a regular file")
	}
	if st.Size() > MaxLedgerBytes {
		return nil, fmt.Errorf(".engram/ledger.jsonl exceeds maximum size (%d bytes)", MaxLedgerBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxLedgerBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxLedgerBytes {
		return nil, fmt.Errorf(".engram/ledger.jsonl exceeds maximum size (%d bytes)", MaxLedgerBytes)
	}
	return data, nil
}
