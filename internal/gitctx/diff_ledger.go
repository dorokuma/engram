package gitctx

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dorokuma/engram/internal/memory"
)

const LedgerRelPath = ".engram/ledger.jsonl"

// DiffFiles returns repository-relative files changed in staged index, against baseRef, or in working tree.
func DiffFiles(ctx context.Context, worktreeRoot string, staged bool, baseRef string) ([]string, error) {
	if staged {
		out, err := gitRun(ctx, worktreeRoot, "diff", "--cached", "--name-only")
		if err != nil {
			return nil, err
		}
		return parseLinesAsPaths(out), nil
	}
	if strings.TrimSpace(baseRef) != "" {
		base := strings.TrimSpace(baseRef)
		out, err := gitRun(ctx, worktreeRoot, "diff", "--name-only", base+"...HEAD")
		if err != nil {
			out, err = gitRun(ctx, worktreeRoot, "diff", "--name-only", base+"..HEAD")
			if err != nil {
				return nil, err
			}
		}
		return parseLinesAsPaths(out), nil
	}
	return ChangedFiles(ctx, worktreeRoot)
}

var (
	hunkFuncRe = regexp.MustCompile(`@@[^@]+@@\s*(?:func\s+(?:\([^)]*\)\s*)?|def\s+|class\s+|(?:export\s+)?(?:async\s+)?function\s+|(?:pub\s+)?(?:async\s+)?fn\s+|type\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)
	addedSymRe = regexp.MustCompile(`^\+\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+|def\s+|class\s+|(?:export\s+)?(?:async\s+)?function\s+|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|enum|trait)\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)
)

// DiffChangedSymbols extracts function/type/class symbol names touched in the active diff.
func DiffChangedSymbols(ctx context.Context, worktreeRoot string, staged bool, baseRef string) []string {
	var args []string
	switch {
	case staged:
		args = []string{"diff", "--cached", "-U0"}
	case strings.TrimSpace(baseRef) != "":
		base := strings.TrimSpace(baseRef)
		args = []string{"diff", "-U0", base + "...HEAD"}
	default:
		args = []string{"diff", "-U0"}
	}
	out, err := gitRun(ctx, worktreeRoot, args...)
	if err != nil && strings.TrimSpace(baseRef) != "" {
		out, err = gitRun(ctx, worktreeRoot, "diff", "-U0", strings.TrimSpace(baseRef)+"..HEAD")
	}
	if err != nil || out == "" {
		return nil
	}
	var syms []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "@@") {
			if m := hunkFuncRe.FindStringSubmatch(line); len(m) >= 2 {
				syms = append(syms, m[1])
			}
		} else if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			if m := addedSymRe.FindStringSubmatch(line); len(m) >= 2 {
				syms = append(syms, m[1])
			}
		}
	}
	return memory.NormalizeList(syms, false)
}

// WriteLedgerFile atomically writes a redacted JSONL ledger into .engram/ledger.jsonl.
func WriteLedgerFile(worktreeRoot string, payload []byte) (string, error) {
	full := filepath.Join(worktreeRoot, filepath.FromSlash(LedgerRelPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", err
	}
	tmp := full + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, full); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return full, nil
}

// ReadLedgerFile reads .engram/ledger.jsonl if present.
func ReadLedgerFile(worktreeRoot string) ([]byte, error) {
	full := filepath.Join(worktreeRoot, filepath.FromSlash(LedgerRelPath))
	return os.ReadFile(full)
}

func parseLinesAsPaths(out string) []string {
	var raw []string
	for _, line := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			raw = append(raw, t)
		}
	}
	return memory.NormalizeList(raw, true)
}
