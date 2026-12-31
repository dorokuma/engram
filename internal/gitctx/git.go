package gitctx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/dorokuma/engram/internal/memory"
)

const NotesRef = "refs/notes/engram"

const repoIDFileName = "repo_id"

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
// and unborn repositories without commits. It persists the canonical repo_id under
// <CommonDir>/engram when that directory already exists.
func Discover(ctx context.Context, startDir string) (RepoInfo, error) {
	return discover(ctx, startDir, true)
}

// DiscoverReadOnly resolves Git metadata exactly like Discover but never writes
// <CommonDir>/engram/repo_id, so read-only callers (MCP --read-only) leave zero filesystem
// side effects behind. The computed RepoID is identical either way.
func DiscoverReadOnly(ctx context.Context, startDir string) (RepoInfo, error) {
	return discover(ctx, startDir, false)
}

func discover(ctx context.Context, startDir string, persistRepoID bool) (RepoInfo, error) {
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

	headSHA, _ := gitRun(ctx, worktreeRoot, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}")
	branch, err := gitRun(ctx, worktreeRoot, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch == "" {
		if len(headSHA) >= 7 {
			branch = "detached@" + headSHA[:7]
		} else {
			branch = "HEAD"
		}
	}

	repoID := computeRepoID(ctx, worktreeRoot, commonDir, headSHA, persistRepoID)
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

func computeRepoID(ctx context.Context, worktreeRoot, commonDir, headSHA string, persistRepoID bool) string {
	if persisted, err := ReadPersistedRepoID(commonDir); err == nil && persisted != "" {
		return persisted
	}

	seed := commonDir
	if headSHA != "" && !isShallowRepository(ctx, worktreeRoot) {
		if roots, err := gitRun(ctx, worktreeRoot, "rev-list", "--max-parents=0", "--end-of-options", headSHA); err == nil && roots != "" {
			lines := strings.Split(strings.TrimSpace(roots), "\n")
			if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
				seed = "root:" + strings.TrimSpace(lines[len(lines)-1])
			}
		}
	}
	id := hashRepoSeed(seed)
	// Persist canonical repo_id once the repository has at least one commit and
	// <CommonDir>/engram already exists (avoids creating directories on read-only Discover
	// and preserves unborn-repo -> first-commit migration).
	if headSHA != "" && persistRepoID {
		_ = PersistRepoID(commonDir, id)
	}
	return id
}

func isShallowRepository(ctx context.Context, worktreeRoot string) bool {
	out, err := gitRun(ctx, worktreeRoot, "rev-parse", "--is-shallow-repository")
	return err == nil && strings.EqualFold(strings.TrimSpace(out), "true")
}

func hashRepoSeed(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "repo_" + hex.EncodeToString(sum[:8])
}

func isValidRepoID(id string) bool {
	if !strings.HasPrefix(id, "repo_") || len(id) != 21 {
		return false
	}
	for i := 5; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ReadPersistedRepoID reads the canonical repo_id stored under <commonDir>/engram/repo_id,
// rejecting symlinks and malformed IDs.
func ReadPersistedRepoID(commonDir string) (string, error) {
	if strings.TrimSpace(commonDir) == "" {
		return "", errors.New("empty common dir")
	}
	commonReal, err := resolveRealDir(commonDir)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(commonReal, "engram")
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", errors.New("engram metadata directory must be a non-symlink directory")
	}
	full := filepath.Join(dir, repoIDFileName)
	st, err := os.Lstat(full)
	if err != nil {
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return "", errors.New("repo_id must be a regular non-symlink file")
	}
	if st.Size() > 128 {
		return "", errors.New("repo_id file exceeds maximum size")
	}
	f, err := os.Open(full)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if !isValidRepoID(id) {
		return "", fmt.Errorf("invalid persisted repo_id %q", id)
	}
	return id, nil
}

// PersistRepoID atomically stores canonical repoID at <commonDir>/engram/repo_id if
// <commonDir>/engram already exists as a non-symlink directory.
func PersistRepoID(commonDir, repoID string) error {
	repoID = strings.TrimSpace(repoID)
	if !isValidRepoID(repoID) {
		return fmt.Errorf("invalid repo_id %q", repoID)
	}
	if strings.TrimSpace(commonDir) == "" {
		return errors.New("empty common dir")
	}
	commonReal, err := resolveRealDir(commonDir)
	if err != nil {
		return err
	}
	dir := filepath.Join(commonReal, "engram")
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("engram metadata directory must be a non-symlink directory")
	}
	evalDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if !isWithinDir(commonReal, evalDir) {
		return errors.New("engram metadata directory escapes git common dir")
	}
	full := filepath.Join(evalDir, repoIDFileName)
	if st, err := os.Lstat(full); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("repo_id path must be a regular non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	tmp, err := os.CreateTemp(evalDir, ".repo_id-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(repoID + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if st, err := os.Lstat(full); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("repo_id path became non-regular before rename")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmpName, full); err != nil {
		return err
	}
	committed = true
	return nil
}

// ResolveCommitRef validates that ref cannot be interpreted as a Git option and resolves
// it to a canonical lowercase hexadecimal commit SHA.
func ResolveCommitRef(ctx context.Context, worktreeRoot, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("empty git commit ref")
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("invalid git ref %q: must not start with '-'", ref)
	}
	if strings.ContainsAny(ref, "\x00\r\n") {
		return "", fmt.Errorf("invalid git ref %q: contains control characters", ref)
	}
	sha, err := gitRun(ctx, worktreeRoot, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve commit %q: %w", ref, err)
	}
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !isHexSHA(sha) {
		return "", fmt.Errorf("resolved ref %q is not a valid commit SHA", ref)
	}
	return sha, nil
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ChangedFiles returns normalized repository-relative paths currently staged, modified,
// or untracked (excluding gitignored files).
func ChangedFiles(ctx context.Context, worktreeRoot string) ([]string, error) {
	var raw []string
	cmds := [][]string{
		{"diff", "--no-ext-diff", "--no-textconv", "--cached", "--name-only", "-z"},
		{"diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z"},
		{"ls-files", "--others", "--exclude-standard", "-z"},
	}
	for _, args := range cmds {
		out, err := gitRunRaw(ctx, worktreeRoot, args...)
		if err != nil {
			continue
		}
		raw = append(raw, splitNulNonEmpty(out)...)
	}
	return memory.NormalizeList(raw, true), nil
}

// RecentCommitFiles returns files touched by the most recent n commits (used as fallback
// context when the working tree is clean).
func RecentCommitFiles(ctx context.Context, worktreeRoot string, n int) []string {
	if n <= 0 {
		n = 1
	}
	out, err := gitRunRaw(ctx, worktreeRoot, "log", "-n", strconv.Itoa(n), "-m", "--first-parent", "--pretty=format:", "--name-only", "-z")
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseNulPaths(out)
}

// ComputeDrift evaluates how much anchored pathGlobs have changed between anchorSHA and HEAD.
func ComputeDrift(ctx context.Context, worktreeRoot, anchorSHA, headSHA string, pathGlobs []string) memory.DriftInfo {
	if strings.TrimSpace(anchorSHA) == "" || strings.TrimSpace(headSHA) == "" {
		return memory.DriftInfo{
			Level: memory.FreshnessUnknown,
			Note:  "missing anchor commit or unborn HEAD",
		}
	}
	resolvedAnchor, err := ResolveCommitRef(ctx, worktreeRoot, anchorSHA)
	if err != nil {
		return memory.DriftInfo{
			Level: memory.FreshnessUnknown,
			Note:  "anchor commit not reachable (rebased or shallow clone)",
		}
	}
	resolvedHead, err := ResolveCommitRef(ctx, worktreeRoot, headSHA)
	if err != nil {
		return memory.DriftInfo{
			Level: memory.FreshnessUnknown,
			Note:  "HEAD commit not reachable",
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

	if resolvedAnchor == resolvedHead {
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
	if _, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", "--end-of-options", resolvedAnchor, resolvedHead); err != nil {
		if ctx.Err() != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to evaluate commit ancestry",
			}
		}
		diverged = true
	}

	revRange := resolvedAnchor + ".." + resolvedHead
	var commits int
	var diffRaw []byte
	if diverged {
		countArgs := append([]string{"rev-list", "--count", "--cherry-pick", "--end-of-options", resolvedAnchor + "..." + resolvedHead, "--"}, pathspecs...)
		countStr, err := gitRun(ctx, worktreeRoot, countArgs...)
		if err != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to compute diverged commit drift",
			}
		}
		commits, _ = strconv.Atoi(strings.TrimSpace(countStr))
		diffArgs := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z", "--end-of-options", resolvedAnchor, resolvedHead, "--"}, pathspecs...)
		diffRaw, err = gitRunRaw(ctx, worktreeRoot, diffArgs...)
		if err != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to compute diverged diff drift",
			}
		}
	} else {
		countArgs := append([]string{"rev-list", "--count", "--end-of-options", revRange, "--"}, pathspecs...)
		countStr, err := gitRun(ctx, worktreeRoot, countArgs...)
		if err != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to compute commit drift",
			}
		}
		commits, _ = strconv.Atoi(strings.TrimSpace(countStr))
		diffArgs := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z", "--end-of-options", revRange, "--"}, pathspecs...)
		diffRaw, err = gitRunRaw(ctx, worktreeRoot, diffArgs...)
		if err != nil {
			return memory.DriftInfo{
				Level: memory.FreshnessUnknown,
				Note:  "unable to compute diff drift",
			}
		}
	}
	linesChanged, binaryChanged := sumNumstatZ(diffRaw)

	// Rebase with identical final file content on the anchored paths should not trigger false drift.
	if diverged && linesChanged == 0 && !binaryChanged {
		return memory.DriftInfo{
			Level: memory.FreshnessFresh,
		}
	}

	info := memory.DriftInfo{
		CommitsSince: commits,
		LinesChanged: linesChanged,
	}
	switch {
	case commits >= 4 || linesChanged >= 80:
		info.Level = memory.FreshnessStale
		if binaryChanged && linesChanged == 0 {
			info.Note = fmt.Sprintf("%d commits / binary file changed since anchor — verify before trusting", commits)
		} else {
			info.Note = fmt.Sprintf("%d commits / %d lines changed since anchor — verify before trusting", commits, linesChanged)
		}
	case commits > 0 || linesChanged > 0 || binaryChanged:
		info.Level = memory.FreshnessAging
		if binaryChanged && linesChanged == 0 {
			info.Note = fmt.Sprintf("%d commit(s) / binary file changed since anchor", commits)
		} else {
			info.Note = fmt.Sprintf("%d commit(s) / %d lines changed since anchor", commits, linesChanged)
		}
	default:
		info.Level = memory.FreshnessFresh
	}
	if diverged && info.Level != memory.FreshnessFresh {
		info.Note = "diverged branch: " + info.Note
	}
	return info
}

func isGlobPattern(p string) bool {
	return strings.ContainsAny(p, "*?[{")
}

func findDeletedLiteralPaths(worktreeRoot string, pathGlobs []string) []string {
	var missing []string
	for _, raw := range pathGlobs {
		p := memory.NormalizePath(raw)
		if p == "" || isGlobPattern(p) {
			continue
		}
		relFS := filepath.FromSlash(p)
		if !filepath.IsLocal(relFS) {
			continue
		}
		full := filepath.Join(worktreeRoot, relFS)
		if _, err := os.Lstat(full); err != nil {
			if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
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
		for _, expanded := range expandBraceGlob(p) {
			if strings.ContainsAny(expanded, "*?[") {
				specs = append(specs, ":(glob)"+expanded)
			} else {
				specs = append(specs, ":(literal)"+expanded)
			}
		}
	}
	if !hasSpecific {
		return nil, true
	}
	return specs, false
}

// expandBraceGlob expands simple "{a,b}" brace alternatives so Git pathspecs match
// brace-glob anchors such as "a/{b,c}.go" (Git's :(glob) does not natively expand braces).
func expandBraceGlob(pattern string) []string {
	const maxExpansions = 32
	results := []string{pattern}
	for {
		expandedAny := false
		var next []string
		for _, cur := range results {
			open := strings.IndexByte(cur, '{')
			if open < 0 {
				next = append(next, cur)
				continue
			}
			depth := 0
			closeIdx := -1
			var alts []string
			segStart := open + 1
			for i := open; i < len(cur); i++ {
				switch cur[i] {
				case '{':
					depth++
				case '}':
					depth--
					if depth == 0 {
						alts = append(alts, cur[segStart:i])
						closeIdx = i
					}
				case ',':
					if depth == 1 {
						alts = append(alts, cur[segStart:i])
						segStart = i + 1
					}
				}
				if closeIdx >= 0 {
					break
				}
			}
			if closeIdx < 0 || len(alts) == 0 {
				next = append(next, cur)
				continue
			}
			prefix := cur[:open]
			suffix := cur[closeIdx+1:]
			if len(next)+len(alts) > maxExpansions {
				return []string{pattern}
			}
			for _, alt := range alts {
				next = append(next, prefix+alt+suffix)
			}
			expandedAny = true
		}
		results = next
		if !expandedAny {
			break
		}
	}
	return results
}

func sumNumstatZ(raw []byte) (linesChanged int, binaryChanged bool) {
	if len(raw) == 0 {
		return 0, false
	}
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i < len(parts); i++ {
		if len(parts[i]) == 0 {
			continue
		}
		fields := strings.SplitN(string(parts[i]), "\t", 3)
		if len(fields) < 3 {
			continue
		}
		// In `git diff --numstat -z`, renames emit "<add>\t<del>\t\0<old>\0<new>\0".
		if fields[2] == "" {
			i += 2
		}
		if fields[0] == "-" && fields[1] == "-" {
			binaryChanged = true
			continue
		}
		add, err1 := strconv.Atoi(fields[0])
		del, err2 := strconv.Atoi(fields[1])
		if err1 == nil {
			linesChanged += add
		}
		if err2 == nil {
			linesChanged += del
		}
	}
	return linesChanged, binaryChanged
}

// BranchMerged reports whether branchName has actually been merged into HEAD (via merge commit,
// rebase merge, or squash merge), avoiding false positives on zero-unique-commit branches,
// parent branches of feature sub-branches, and default/integration branches.
func BranchMerged(ctx context.Context, worktreeRoot, branchName, currentBranch, anchorSHA string) bool {
	branchName = strings.TrimSpace(branchName)
	currentBranch = strings.TrimSpace(currentBranch)
	anchorSHA = strings.TrimSpace(anchorSHA)
	if branchName == "" || branchName == currentBranch || branchName == "HEAD" || strings.HasPrefix(branchName, "detached@") {
		return false
	}
	if strings.HasPrefix(branchName, "-") || strings.ContainsAny(branchName, "\x00\r\n") {
		return false
	}
	if isDefaultBranch(ctx, worktreeRoot, branchName) {
		return false
	}
	headSHA, err := ResolveCommitRef(ctx, worktreeRoot, "HEAD")
	if err != nil {
		return false
	}

	// If the local branch ref still exists, inspect its current tip.
	if tipSHA, err := ResolveCommitRef(ctx, worktreeRoot, "refs/heads/"+branchName); err == nil {
		return commitMergedIntoHead(ctx, worktreeRoot, tipSHA, headSHA)
	}

	// Branch ref was deleted: resolve anchorSHA and verify actual merge/rebase/squash into HEAD.
	if anchorSHA == "" {
		return false
	}
	resolvedAnchor, err := ResolveCommitRef(ctx, worktreeRoot, anchorSHA)
	if err != nil {
		return false
	}
	return commitMergedIntoHead(ctx, worktreeRoot, resolvedAnchor, headSHA)
}

func isDefaultBranch(ctx context.Context, worktreeRoot, branchName string) bool {
	switch strings.ToLower(branchName) {
	case "main", "master", "develop", "development", "trunk", "default":
		return true
	}
	if out, err := gitRun(ctx, worktreeRoot, "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil && out != "" {
		trimmed := strings.TrimPrefix(strings.TrimSpace(out), "origin/")
		if trimmed != "" && trimmed == branchName {
			return true
		}
	}
	return false
}

func commitMergedIntoHead(ctx context.Context, worktreeRoot, targetSHA, headSHA string) bool {
	if targetSHA == "" || headSHA == "" || targetSHA == headSHA {
		return false
	}
	if isMergedViaMergeCommit(ctx, worktreeRoot, targetSHA, headSHA) {
		return true
	}
	if isRebaseMerged(ctx, worktreeRoot, targetSHA, headSHA) {
		return true
	}
	if isSquashMerged(ctx, worktreeRoot, targetSHA, headSHA) {
		return true
	}
	return false
}

// isMergedViaMergeCommit checks whether targetSHA is reachable from HEAD through a
// non-first parent of a merge commit along HEAD's first-parent ancestry path.
// This rejects commits that were already on HEAD's first-parent line (such as
// zero-unique-commit topic branches or parent branches of a feature sub-branch).
func isMergedViaMergeCommit(ctx context.Context, worktreeRoot, targetSHA, headSHA string) bool {
	if _, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", "--end-of-options", targetSHA, headSHA); err != nil {
		return false
	}
	mergesOut, err := gitRun(ctx, worktreeRoot, "rev-list", "--merges", "--ancestry-path", "--end-of-options", targetSHA+".."+headSHA)
	if err != nil || strings.TrimSpace(mergesOut) == "" {
		return false
	}
	fpOut, err := gitRun(ctx, worktreeRoot, "rev-list", "--topo-order", "--first-parent", "--ancestry-path", "--parents", "--end-of-options", targetSHA+".."+headSHA)
	if err != nil || strings.TrimSpace(fpOut) == "" {
		return false
	}
	lines := strings.Split(strings.TrimSpace(fpOut), "\n")
	oldest := strings.TrimSpace(lines[len(lines)-1])
	fields := strings.Fields(oldest)
	// fields = [commit, parent1, parent2, ...]; must be a merge commit (>= 2 parents).
	if len(fields) < 3 {
		return false
	}
	firstParent := fields[1]
	// If targetSHA is already an ancestor of firstParent, it was on the mainline BEFORE this merge.
	if _, err := gitRun(ctx, worktreeRoot, "merge-base", "--is-ancestor", "--end-of-options", targetSHA, firstParent); err == nil {
		return false
	}
	return true
}

// isRebaseMerged uses `git cherry HEAD <target>` to detect rebase-merged branches
// (all commits in HEAD..target have equivalent patch-ids in HEAD, and at least one commit exists).
func isRebaseMerged(ctx context.Context, worktreeRoot, targetSHA, headSHA string) bool {
	out, err := gitRun(ctx, worktreeRoot, "cherry", "--end-of-options", headSHA, targetSHA)
	if err != nil || strings.TrimSpace(out) == "" {
		return false
	}
	hasMinus := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "+ ") {
			return false
		}
		if strings.HasPrefix(line, "- ") {
			hasMinus = true
		}
	}
	return hasMinus
}

// isSquashMerged checks whether the squashed diff of targetSHA since its merge-base with HEAD
// matches the patch-id of a commit on HEAD's first-parent history since that merge-base.
func isSquashMerged(ctx context.Context, worktreeRoot, targetSHA, headSHA string) bool {
	mb, err := gitRun(ctx, worktreeRoot, "merge-base", "--end-of-options", headSHA, targetSHA)
	if err != nil {
		return false
	}
	mb = strings.ToLower(strings.TrimSpace(mb))
	if !isHexSHA(mb) || mb == targetSHA || mb == headSHA {
		return false
	}
	diffRaw, err := gitRunRaw(ctx, worktreeRoot, "diff", "--no-ext-diff", "--no-textconv", "--end-of-options", mb, targetSHA, "--")
	if err != nil || len(bytes.TrimSpace(diffRaw)) == 0 {
		return false
	}
	targetPatchID, err := computeSinglePatchID(ctx, worktreeRoot, diffRaw)
	if err != nil || targetPatchID == "" || strings.Trim(targetPatchID, "0") == "" {
		return false
	}
	logPatchRaw, err := gitRunRaw(ctx, worktreeRoot, "log", "-p", "--no-ext-diff", "--no-textconv", "--first-parent", "--max-count=100", "--end-of-options", mb+".."+headSHA, "--")
	if err != nil || len(logPatchRaw) == 0 {
		return false
	}
	patchIDs, err := computePatchIDs(ctx, worktreeRoot, logPatchRaw)
	if err != nil {
		return false
	}
	for _, pid := range patchIDs {
		if pid == targetPatchID {
			return true
		}
	}
	return false
}

func computeSinglePatchID(ctx context.Context, worktreeRoot string, diff []byte) (string, error) {
	ids, err := computePatchIDs(ctx, worktreeRoot, diff)
	if err != nil || len(ids) == 0 {
		return "", err
	}
	return ids[0], nil
}

func computePatchIDs(ctx context.Context, worktreeRoot string, input []byte) ([]string, error) {
	cmd := gitCmd(ctx, worktreeRoot, "patch-id", "--stable")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git patch-id: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	var ids []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 && fields[0] != "" {
			ids = append(ids, fields[0])
		}
	}
	return ids, nil
}

// CommitInfo holds commit metadata and modified paths for trailer extraction.
type CommitInfo struct {
	SHA     string
	Branch  string
	Message string
	Files   []string
}

// ReadCommit reads a commit's full message and touched files (including merge commits).
func ReadCommit(ctx context.Context, worktreeRoot, ref string) (CommitInfo, error) {
	if strings.TrimSpace(ref) == "" {
		ref = "HEAD"
	}
	sha, err := ResolveCommitRef(ctx, worktreeRoot, ref)
	if err != nil {
		return CommitInfo{}, err
	}
	msg, err := gitRun(ctx, worktreeRoot, "log", "-1", "--format=%B", "--end-of-options", sha, "--")
	if err != nil {
		return CommitInfo{}, fmt.Errorf("read commit message: %w", err)
	}
	filesRaw, _ := gitRunRaw(ctx, worktreeRoot, "show", "--no-ext-diff", "--no-textconv", "--first-parent", "-m", "--name-only", "-z", "--format=", "--end-of-options", sha, "--")
	branch, _ := gitRun(ctx, worktreeRoot, "symbolic-ref", "--short", "HEAD")
	return CommitInfo{
		SHA:     sha,
		Branch:  branch,
		Message: msg,
		Files:   parseNulPaths(filesRaw),
	}, nil
}

// NotesRefPresent reports whether refs/notes/engram exists and has at least one note entry,
// without reading any note blobs.
func NotesRefPresent(ctx context.Context, worktreeRoot string) bool {
	out, err := gitRun(ctx, worktreeRoot, "notes", "--ref="+NotesRef, "list")
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) != ""
}

func notesIdentityArgs(ctx context.Context, worktreeRoot string) []string {
	var args []string
	if out, err := gitRun(ctx, worktreeRoot, "config", "--get", "user.name"); err != nil || strings.TrimSpace(out) == "" {
		args = append(args, "-c", "user.name=engram")
	}
	if out, err := gitRun(ctx, worktreeRoot, "config", "--get", "user.email"); err != nil || strings.TrimSpace(out) == "" {
		args = append(args, "-c", "user.email=engram@local")
	}
	return args
}

// WriteNotesLedger writes a JSONL memory ledger to refs/notes/engram attached to targetCommit.
func WriteNotesLedger(ctx context.Context, worktreeRoot, targetCommit string, payload []byte) error {
	if strings.TrimSpace(targetCommit) == "" {
		return errors.New("cannot write git notes without a HEAD commit")
	}
	sha, err := ResolveCommitRef(ctx, worktreeRoot, targetCommit)
	if err != nil {
		return fmt.Errorf("invalid target commit %q: %w", targetCommit, err)
	}
	writeArgs := append(notesIdentityArgs(ctx, worktreeRoot), "notes", "--ref="+NotesRef, "add", "-f", "-F", "-", "--end-of-options", sha)
	cmd := gitCmd(ctx, worktreeRoot, writeArgs...)
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git notes write failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ReadNotesLedgers reads all note payloads stored under refs/notes/engram, enforcing MaxLedgerBytes per note blob.
func ReadNotesLedgers(ctx context.Context, worktreeRoot string) ([][]byte, error) {
	return readNotesLedgersWithLimit(ctx, worktreeRoot, MaxLedgerBytes)
}

func readNotesLedgersWithLimit(ctx context.Context, worktreeRoot string, maxBytes int64) ([][]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid notes ledger size limit: %d", maxBytes)
	}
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
		blobSHA := strings.ToLower(fields[0])
		if !isHexSHA(blobSHA) {
			continue
		}
		sizeStr, err := gitRun(ctx, worktreeRoot, "cat-file", "-s", blobSHA)
		if err != nil {
			continue
		}
		size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid git note blob size %q for %s: %w", sizeStr, blobSHA, err)
		}
		if size > maxBytes {
			return nil, fmt.Errorf("git note blob %s exceeds maximum size (%d > %d bytes)", blobSHA, size, maxBytes)
		}
		data, err := gitRunRawLimited(ctx, worktreeRoot, maxBytes, "cat-file", "blob", blobSHA)
		if err != nil {
			if errors.Is(err, errGitOutputTooLarge) {
				return nil, fmt.Errorf("git note blob %s exceeds maximum size (%d bytes)", blobSHA, maxBytes)
			}
			continue
		}
		payloads = append(payloads, data)
	}
	return payloads, nil
}

// PruneNotesExcept removes all note entries under refs/notes/engram except the note
// attached to keepCommit, returning the number of pruned note entries.
func PruneNotesExcept(ctx context.Context, worktreeRoot, keepCommit string) (int, error) {
	keepSHA, err := ResolveCommitRef(ctx, worktreeRoot, keepCommit)
	if err != nil {
		return 0, fmt.Errorf("invalid keep commit %q: %w", keepCommit, err)
	}
	out, err := gitRun(ctx, worktreeRoot, "notes", "--ref="+NotesRef, "list")
	if err != nil || strings.TrimSpace(out) == "" {
		return 0, nil
	}
	var toRemove []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		targetSHA := strings.ToLower(fields[1])
		if !isHexSHA(targetSHA) || targetSHA == keepSHA {
			continue
		}
		toRemove = append(toRemove, targetSHA)
	}
	if len(toRemove) == 0 {
		return 0, nil
	}
	const batchSize = 200
	pruned := 0
	for i := 0; i < len(toRemove); i += batchSize {
		end := i + batchSize
		if end > len(toRemove) {
			end = len(toRemove)
		}
		idArgs := notesIdentityArgs(ctx, worktreeRoot)
		args := append(append(idArgs, "notes", "--ref="+NotesRef, "remove", "--ignore-missing", "--end-of-options"), toRemove[i:end]...)
		if _, err := gitRun(ctx, worktreeRoot, args...); err != nil {
			return pruned, err
		}
		pruned += end - i
	}
	return pruned, nil
}

var blockedGitEnvVars = map[string]struct{}{
	"GIT_DIR":                          {},
	"GIT_WORK_TREE":                    {},
	"GIT_INDEX_FILE":                   {},
	"GIT_COMMON_DIR":                   {},
	"GIT_OBJECT_DIRECTORY":             {},
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": {},
	"GIT_EXEC_PATH":                    {},
	"GIT_EXTERNAL_DIFF":                {},
	"GIT_PAGER":                        {},
	"GIT_SSH_COMMAND":                  {},
}

func sanitizedGitEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			key := strings.ToUpper(entry[:idx])
			if strings.HasPrefix(key, "GIT_CONFIG_") {
				continue
			}
			if _, blocked := blockedGitEnvVars[key]; blocked {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func filterSubcommandIndex(args []string) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return -1
		}
		if a == "-c" || a == "-C" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "diff" || a == "status" {
			return i
		}
		return -1
	}
	return -1
}

func hasIgnoreSubmodulesFlag(args []string) bool {
	for _, a := range args {
		if a == "--" || a == "--end-of-options" {
			break
		}
		if a == "--ignore-submodules" || strings.HasPrefix(a, "--ignore-submodules=") {
			return true
		}
	}
	return false
}

func disabledFilterOverrides(ctx context.Context, dir string) (args, env []string) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Enumerate all visible filter.<name>.* keys without executing any external driver.
	cmd := exec.CommandContext(ctx, "git",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat",
		"config", "--name-only", "-z", "--get-regexp", `^filter\.`,
	)
	cmd.Env = sanitizedGitEnv()
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var eqDrivers []string
	for _, key := range splitNulNonEmpty(out) {
		if len(key) <= len("filter.") || !strings.EqualFold(key[:len("filter.")], "filter.") {
			continue
		}
		rest := key[len("filter."):]
		dot := strings.LastIndexByte(rest, '.')
		if dot <= 0 {
			continue
		}
		driver := rest[:dot]
		if driver == "" || strings.IndexByte(driver, 0) >= 0 {
			continue
		}
		if _, dup := seen[driver]; dup {
			continue
		}
		seen[driver] = struct{}{}
		if strings.IndexByte(driver, '=') >= 0 {
			eqDrivers = append(eqDrivers, driver)
			continue
		}
		args = append(args,
			"-c", "filter."+driver+".clean=",
			"-c", "filter."+driver+".process=",
			"-c", "filter."+driver+".smudge=",
			"-c", "filter."+driver+".required=false",
		)
	}
	if len(eqDrivers) > 0 {
		// Pass drivers containing '=' via GIT_CONFIG_COUNT/KEY/VALUE so Git does not split
		// the key on '=' as it does for `-c <key>=<value>`.
		env = make([]string, 0, 1+len(eqDrivers)*8)
		idx := 0
		for _, driver := range eqDrivers {
			for _, kv := range [][2]string{
				{"clean", ""},
				{"process", ""},
				{"smudge", ""},
				{"required", "false"},
			} {
				env = append(env,
					fmt.Sprintf("GIT_CONFIG_KEY_%d=filter.%s.%s", idx, driver, kv[0]),
					fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", idx, kv[1]),
				)
				idx++
			}
		}
		env = append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", idx))
	}
	return args, env
}

func gitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	subIdx := filterSubcommandIndex(args)
	var filterArgs, filterEnv []string
	if subIdx >= 0 {
		filterArgs, filterEnv = disabledFilterOverrides(ctx, dir)
	}
	fullArgs := make([]string, 0, len(args)+len(filterArgs)+17)
	fullArgs = append(fullArgs,
		"-C", dir,
		"-c", "core.quotepath=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat",
		"-c", "diff.external=",
	)
	if subIdx >= 0 {
		fullArgs = append(fullArgs,
			"-c", "diff.ignoreSubmodules=dirty",
			"-c", "status.submoduleSummary=false",
		)
		fullArgs = append(fullArgs, filterArgs...)
		fullArgs = append(fullArgs, args[:subIdx+1]...)
		if !hasIgnoreSubmodulesFlag(args[subIdx+1:]) {
			fullArgs = append(fullArgs, "--ignore-submodules=dirty")
		}
		fullArgs = append(fullArgs, args[subIdx+1:]...)
	} else {
		fullArgs = append(fullArgs, args...)
	}
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	env := sanitizedGitEnv()
	if len(filterEnv) > 0 {
		env = append(env, filterEnv...)
	}
	cmd.Env = env
	return cmd
}

var errGitOutputTooLarge = errors.New("git command output exceeded size limit")

func gitRunRawLimited(ctx context.Context, dir string, maxBytes int64, args ...string) ([]byte, error) {
	cmd := gitCmd(ctx, dir, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("git %s: stdout pipe: %w", strings.Join(args, " "), err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	if int64(len(data)) > maxBytes {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("git %s: %w (%d bytes)", strings.Join(args, " "), errGitOutputTooLarge, maxBytes)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), readErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), waitErr, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

func gitRun(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := gitCmd(ctx, dir, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func gitRunRaw(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := gitCmd(ctx, dir, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func splitNulNonEmpty(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
	}
	return out
}

func parseNulPaths(raw []byte) []string {
	return memory.NormalizeList(splitNulNonEmpty(raw), true)
}

func resolveRealDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%q is not a directory", dir)
	}
	return real, nil
}

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == "" {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
