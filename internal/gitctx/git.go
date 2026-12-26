package gitctx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dorokuma/engram/internal/memory"
)

const NotesRef = "refs/notes/engram"

// RepoInfo captures Git topology for either a main checkout or a linked worktree.
type RepoInfo struct {
	RepoID         string `json:"repo_id"`
	FallbackRepoID string `json:"-"`
	WorktreeRoot   string `json:"worktree_root"`
	GitDir         string `json:"git_dir"`
	CommonDir      string `json:"common_dir"`
	HeadSHA        string `json:"head_sha"`
	Branch         string `json:"branch"`
	IsWorktree     bool   `json:"is_worktree"`
}

// StorePath returns the shared SQLite database path inside git-common-dir so all
// worktrees of the same repository share one living memory store.
func (r RepoInfo) StorePath() string {
	return filepath.Join(r.CommonDir, "engram", "engram.db")
}

// Discover resolves the Git repository containing startDir, supporting linked worktrees
// and unborn repositories without commits.
func Discover(ctx context.Context, startDir string) (RepoInfo, error) {
	if strings.TrimSpace(startDir) == "" {
		wd, err := os.Getwd()
		if err != nil {
			return RepoInfo{}, err
		}
		startDir = wd
	}
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return RepoInfo{}, err
	}
	if resolved, err := filepath.EvalSymlinks(absStart); err == nil {
		absStart = resolved
	}

	topOut, err := gitRun(ctx, absStart, "rev-parse", "--show-toplevel")
	if err != nil {
		return RepoInfo{}, fmt.Errorf("not inside a git repository (%s): %w", absStart, err)
	}
	worktreeRoot := filepath.Clean(topOut)
	if resolved, err := filepath.EvalSymlinks(worktreeRoot); err == nil {
		worktreeRoot = resolved
	}

	gitDirRaw, err := gitRun(ctx, worktreeRoot, "rev-parse", "--git-dir")
	if err != nil {
		return RepoInfo{}, fmt.Errorf("resolve git-dir: %w", err)
	}
	commonDirRaw, err := gitRun(ctx, worktreeRoot, "rev-parse", "--git-common-dir")
	if err != nil {
		return RepoInfo{}, fmt.Errorf("resolve git-common-dir: %w", err)
	}

	gitDir := resolveGitPath(worktreeRoot, gitDirRaw)
	commonDir := resolveGitPath(worktreeRoot, commonDirRaw)

	headSHA, _ := gitRun(ctx, worktreeRoot, "rev-parse", "--verify", "HEAD")
	branch, err := gitRun(ctx, worktreeRoot, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch == "" {
		if len(headSHA) >= 7 {
			branch = "detached@" + headSHA[:7]
		} else {
			branch = "HEAD"
		}
	}

	repoID := computeRepoID(ctx, worktreeRoot, commonDir, headSHA)
	fallbackID := hashRepoSeed(commonDir)

	return RepoInfo{
		RepoID:         repoID,
		FallbackRepoID: fallbackID,
		WorktreeRoot:   worktreeRoot,
		GitDir:         gitDir,
		CommonDir:      commonDir,
		HeadSHA:        headSHA,
		Branch:         branch,
		IsWorktree:     gitDir != commonDir,
	}, nil
}

func resolveGitPath(base, p string) string {
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	return p
}

func computeRepoID(ctx context.Context, worktreeRoot, commonDir, headSHA string) string {
	seed := commonDir
	if headSHA != "" {
		if roots, err := gitRun(ctx, worktreeRoot, "rev-list", "--max-parents=0", "HEAD"); err == nil && roots != "" {
			lines := strings.Split(strings.TrimSpace(roots), "\n")
			if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
				seed = "root:" + strings.TrimSpace(lines[len(lines)-1])
			}
		}
	}
	return hashRepoSeed(seed)
}

func hashRepoSeed(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "repo_" + hex.EncodeToString(sum[:8])
}

// ChangedFiles returns normalized repository-relative paths currently staged, modified,
// or untracked (excluding gitignored files).
func ChangedFiles(ctx context.Context, worktreeRoot string) ([]string, error) {
	var raw []string
	cmds := [][]string{
		{"diff", "--cached", "--name-only"},
		{"diff", "--name-only"},
		{"ls-files", "--others", "--exclude-standard"},
	}
	for _, args := range cmds {
		out, err := gitRun(ctx, worktreeRoot, args...)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				raw = append(raw, t)
			}
		}
	}
	return memory.NormalizeList(raw, true), nil
}

// RecentCommitFiles returns files touched by the most recent n commits (used as fallback
// context when the working tree is clean).
func RecentCommitFiles(ctx context.Context, worktreeRoot string, n int) []string {
	if n <= 0 {
		n = 1
	}
	out, err := gitRun(ctx, worktreeRoot, "log", "-n", strconv.Itoa(n), "--pretty=format:", "--name-only")
	if err != nil || out == "" {
		return nil
	}
	var raw []string
	for _, line := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			raw = append(raw, t)
		}
	}
	return memory.NormalizeList(raw, true)
}

// ComputeDrift evaluates how much anchored pathGlobs have changed between anchorSHA and HEAD.
func ComputeDrift(ctx context.Context, worktreeRoot, anchorSHA, headSHA string, pathGlobs []string) memory.DriftInfo {
	if strings.TrimSpace(anchorSHA) == "" || strings.TrimSpace(headSHA) == "" {
		return memory.DriftInfo{
			Level: memory.FreshnessUnknown,
			Note:  "missing anchor commit or unborn HEAD",
		}
	}
	if _, err := gitRun(ctx, worktreeRoot, "cat-file", "-e", anchorSHA+"^{commit}"); err != nil {
		return memory.DriftInfo{
			Level: memory.FreshnessUnknown,
			Note:  "anchor commit not reachable (rebased or shallow clone)",
		}
	}

	deleted := findDeletedLiteralPaths(worktreeRoot, pathGlobs)
	if len(deleted) > 0 {
		return memory.DriftInfo{
			Level:        memory.FreshnessStale,
			DeletedPaths: deleted,
			Note:         fmt.Sprintf("anchored path(s) missing: %s", strings.Join(deleted, ", ")),
		}
	}

	if anchorSHA == headSHA {
		return memory.DriftInfo{Level: memory.FreshnessFresh}
	}

	pathspecs, repoWideOnly := buildPathspecs(pathGlobs)
	if repoWideOnly {
		return memory.DriftInfo{
			Level: memory.FreshnessFresh,
			Note:  "repo-wide anchor",
		}
	}

	diverged := false
	if _, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", anchorSHA, headSHA); err != nil {
		diverged = true
	}

	revRange := anchorSHA + ".." + headSHA
	var commits int
	var diffOut string
	if diverged {
		countArgs := append([]string{"rev-list", "--count", anchorSHA + "..." + headSHA, "--"}, pathspecs...)
		if countStr, err := gitRun(ctx, worktreeRoot, countArgs...); err == nil {
			commits, _ = strconv.Atoi(strings.TrimSpace(countStr))
		}
		diffArgs := append([]string{"diff", "--numstat", anchorSHA, headSHA, "--"}, pathspecs...)
		diffOut, _ = gitRun(ctx, worktreeRoot, diffArgs...)
	} else {
		countArgs := append([]string{"rev-list", "--count", revRange, "--"}, pathspecs...)
		countStr, err := gitRun(ctx, worktreeRoot, countArgs...)
		if err != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to compute commit drift",
			}
		}
		commits, _ = strconv.Atoi(strings.TrimSpace(countStr))
		diffArgs := append([]string{"diff", "--numstat", revRange, "--"}, pathspecs...)
		diffOut, _ = gitRun(ctx, worktreeRoot, diffArgs...)
	}
	linesChanged := sumNumstat(diffOut)

	info := memory.DriftInfo{
		CommitsSince: commits,
		LinesChanged: linesChanged,
	}
	switch {
	case commits >= 4 || linesChanged >= 80:
		info.Level = memory.FreshnessStale
		info.Note = fmt.Sprintf("%d commits / %d lines changed since anchor — verify before trusting", commits, linesChanged)
	case commits > 0 || linesChanged > 0:
		info.Level = memory.FreshnessAging
		info.Note = fmt.Sprintf("%d commit(s) / %d lines changed since anchor", commits, linesChanged)
	default:
		info.Level = memory.FreshnessFresh
	}
	if diverged && info.Level != memory.FreshnessFresh {
		info.Note = "diverged branch: " + info.Note
	}
	return info
}

func findDeletedLiteralPaths(worktreeRoot string, pathGlobs []string) []string {
	var missing []string
	for _, raw := range pathGlobs {
		p := memory.NormalizePath(raw)
		if p == "" || strings.ContainsAny(p, "*?[") {
			continue
		}
		full := filepath.Join(worktreeRoot, filepath.FromSlash(p))
		if _, err := os.Stat(full); err != nil {
			if os.IsNotExist(err) {
				missing = append(missing, p)
			}
		}
	}
	return missing
}

func buildPathspecs(pathGlobs []string) ([]string, bool) {
	var specs []string
	hasSpecific := false
	for _, raw := range pathGlobs {
		p := memory.NormalizePath(raw)
		if p == "" || p == "**" || p == "*" {
			continue
		}
		hasSpecific = true
		if strings.ContainsAny(p, "*?[") {
			specs = append(specs, ":(glob)"+p)
		} else {
			specs = append(specs, p)
		}
	}
	if !hasSpecific {
		return nil, true
	}
	return specs, false
}

func sumNumstat(out string) int {
	total := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		add, err1 := strconv.Atoi(fields[0])
		del, err2 := strconv.Atoi(fields[1])
		if err1 == nil {
			total += add
		}
		if err2 == nil {
			total += del
		}
	}
	return total
}

// BranchMerged reports whether branchName is already merged into HEAD (either still present as a local
// ref that is an ancestor of HEAD, or cleaned up after its anchor commit became an ancestor of HEAD).
func BranchMerged(ctx context.Context, worktreeRoot, branchName, currentBranch, anchorSHA string) bool {
	branchName = strings.TrimSpace(branchName)
	if branchName == "" || branchName == currentBranch || branchName == "HEAD" || strings.HasPrefix(branchName, "detached@") {
		return false
	}
	if _, err := gitRun(ctx, worktreeRoot, "show-ref", "--verify", "--quiet", "refs/heads/"+branchName); err == nil {
		_, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", "refs/heads/"+branchName, "HEAD")
		return err == nil
	}
	// Feature branch already deleted after merge: verify its anchor commit is an ancestor of HEAD.
	if branchName != "main" && branchName != "master" && strings.TrimSpace(anchorSHA) != "" {
		_, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", anchorSHA, "HEAD")
		return err == nil
	}
	return false
}

// CommitInfo holds commit metadata and modified paths for trailer extraction.
type CommitInfo struct {
	SHA     string
	Branch  string
	Message string
	Files   []string
}

// ReadCommit reads a commit's full message and touched files.
func ReadCommit(ctx context.Context, worktreeRoot, ref string) (CommitInfo, error) {
	if strings.TrimSpace(ref) == "" {
		ref = "HEAD"
	}
	sha, err := gitRun(ctx, worktreeRoot, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return CommitInfo{}, fmt.Errorf("resolve commit %q: %w", ref, err)
	}
	msg, err := gitRun(ctx, worktreeRoot, "log", "-1", "--format=%B", sha)
	if err != nil {
		return CommitInfo{}, fmt.Errorf("read commit message: %w", err)
	}
	filesOut, _ := gitRun(ctx, worktreeRoot, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha)
	var files []string
	for _, line := range strings.Split(filesOut, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			files = append(files, t)
		}
	}
	branch, _ := gitRun(ctx, worktreeRoot, "symbolic-ref", "--short", "HEAD")
	return CommitInfo{
		SHA:     sha,
		Branch:  branch,
		Message: msg,
		Files:   memory.NormalizeList(files, true),
	}, nil
}

// WriteNotesLedger writes a JSONL memory ledger to refs/notes/engram attached to targetCommit.
func WriteNotesLedger(ctx context.Context, worktreeRoot, targetCommit string, payload []byte) error {
	if strings.TrimSpace(targetCommit) == "" {
		return errors.New("cannot write git notes without a HEAD commit")
	}
	cmd := exec.CommandContext(ctx, "git", "-C", worktreeRoot, "notes", "--ref="+NotesRef, "add", "-f", "-F", "-", targetCommit)
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git notes write failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ReadNotesLedgers reads all note payloads stored under refs/notes/engram.
func ReadNotesLedgers(ctx context.Context, worktreeRoot string) ([][]byte, error) {
	out, err := gitRun(ctx, worktreeRoot, "notes", "--ref="+NotesRef, "list")
	if err != nil {
		// No notes ref yet is not an error.
		return nil, nil
	}
	var payloads [][]byte
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		blobSHA := fields[0]
		cmd := exec.CommandContext(ctx, "git", "-C", worktreeRoot, "cat-file", "blob", blobSHA)
		data, err := cmd.Output()
		if err != nil {
			continue
		}
		payloads = append(payloads, data)
	}
	return payloads, nil
}

func gitRun(ctx context.Context, dir string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}
