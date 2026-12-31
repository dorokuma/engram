package gitctx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dorokuma/engram/internal/memory"
)

func initRepoWithCommit(t *testing.T, defaultBranch string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init", "-b", defaultBranch)
	if err := os.WriteFile(filepath.Join(repo, "base.go"), []byte("package base\n\nfunc Base() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: initial commit")
	return repo
}

func TestG1GitOptionInjectionRejected(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")

	pwnFile := filepath.Join(t.TempDir(), "pwn")
	badBase := "--output=" + pwnFile

	if _, err := ResolveCommitRef(ctx, repo, badBase); err == nil {
		t.Fatalf("expected ResolveCommitRef to reject leading '-' ref %q", badBase)
	}
	if _, err := ResolveCommitRef(ctx, repo, ""); err == nil {
		t.Fatal("expected ResolveCommitRef to reject empty ref")
	}
	if _, err := DiffFiles(ctx, repo, false, badBase); err == nil {
		t.Fatal("expected DiffFiles to reject option-like baseRef")
	}
	if syms := DiffChangedSymbols(ctx, repo, false, badBase); len(syms) != 0 {
		t.Fatalf("expected DiffChangedSymbols to reject option-like baseRef, got %v", syms)
	}
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("option injection created file %s", pwnFile)
	}
	if _, err := os.Stat(pwnFile + "...HEAD"); !os.IsNotExist(err) {
		t.Fatalf("option injection created file %s...HEAD", pwnFile)
	}

	if err := WriteNotesLedger(ctx, repo, "-F/etc/passwd", []byte("{}\n")); err == nil {
		t.Fatal("expected WriteNotesLedger to reject option-like targetCommit")
	}
	if NotesRefPresent(ctx, repo) {
		t.Fatal("rejected WriteNotesLedger must not create refs/notes/engram")
	}
	if _, err := ReadCommit(ctx, repo, "--format=%H"); err == nil {
		t.Fatal("expected ReadCommit to reject option-like ref")
	}

	sha, err := ResolveCommitRef(ctx, repo, "HEAD")
	if err != nil || !isHexSHA(sha) {
		t.Fatalf("expected valid hex SHA for HEAD, got sha=%q err=%v", sha, err)
	}
}

func TestG2LedgerSymlinkRejectionConcurrencyAndSizeCap(t *testing.T) {
	repo := initRepoWithCommit(t, "main")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("SENTINEL"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Pre-existing symlink at .engram/ledger.jsonl.tmp must NOT be followed.
	engramDir := filepath.Join(repo, ".engram")
	if err := os.MkdirAll(engramDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(engramDir, "ledger.jsonl.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLedgerFile(repo, []byte(`{"id":"mem_1"}`+"\n")); err != nil {
		t.Fatalf("WriteLedgerFile should succeed using CreateTemp despite .tmp symlink: %v", err)
	}
	gotOutside, err := os.ReadFile(outside)
	if err != nil || string(gotOutside) != "SENTINEL" {
		t.Fatalf("outside file was modified via .tmp symlink! got=%q err=%v", string(gotOutside), err)
	}

	// 2. Concurrent WriteLedgerFile calls must not race or fail.
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, werr := WriteLedgerFile(repo, []byte(`{"id":"mem_concurrent"}`+"\n")); werr != nil {
				errs <- werr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for werr := range errs {
		t.Fatalf("concurrent WriteLedgerFile failed: %v", werr)
	}
	readBack, err := ReadLedgerFile(repo)
	if err != nil || string(readBack) != `{"id":"mem_concurrent"}`+"\n" {
		t.Fatalf("unexpected ReadLedgerFile after concurrent writes: data=%q err=%v", string(readBack), err)
	}

	// 3. Symlink at .engram/ledger.jsonl must be rejected by both WriteLedgerFile and ReadLedgerFile.
	ledgerPath := filepath.Join(engramDir, "ledger.jsonl")
	if err := os.Remove(ledgerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, ledgerPath); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLedgerFile(repo, []byte("evil\n")); err == nil {
		t.Fatal("expected WriteLedgerFile to reject symlink ledger.jsonl")
	}
	if _, err := ReadLedgerFile(repo); err == nil {
		t.Fatal("expected ReadLedgerFile to reject symlink ledger.jsonl")
	}

	// 4. Symlink at .engram directory must be rejected.
	outsideDir := t.TempDir()
	repo2 := initRepoWithCommit(t, "main")
	if err := os.Symlink(outsideDir, filepath.Join(repo2, ".engram")); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLedgerFile(repo2, []byte("evil\n")); err == nil {
		t.Fatal("expected WriteLedgerFile to reject symlink .engram dir")
	}
	if _, err := ReadLedgerFile(repo2); err == nil {
		t.Fatal("expected ReadLedgerFile to reject symlink .engram dir")
	}

	// 5. Oversized ledger (> 16 MiB) must be rejected by ReadLedgerFile.
	repo3 := initRepoWithCommit(t, "main")
	bigDir := filepath.Join(repo3, ".engram")
	if err := os.MkdirAll(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(bigDir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxLedgerBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := ReadLedgerFile(repo3); err == nil {
		t.Fatal("expected ReadLedgerFile to reject file exceeding 16 MiB")
	}
}

func TestG3NonASCIICJKAndSpacesPaths(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")
	baseSHA := runGit(t, repo, "rev-parse", "HEAD")

	cjkRel := "docs/设计.md"
	spaceRel := "dir with space/my file.go"
	for _, rel := range []string{cjkRel, spaceRel} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("package demo\n// 设计\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Untracked detection
	changed, err := ChangedFiles(ctx, repo)
	if err != nil {
		t.Fatalf("ChangedFiles: %v", err)
	}
	if !containsStr(changed, cjkRel) || !containsStr(changed, spaceRel) {
		t.Fatalf("ChangedFiles mangled paths: got %v", changed)
	}

	// Staged detection
	runGit(t, repo, "add", "-A")
	stagedFiles, err := DiffFiles(ctx, repo, true, "")
	if err != nil {
		t.Fatalf("DiffFiles staged: %v", err)
	}
	if !containsStr(stagedFiles, cjkRel) || !containsStr(stagedFiles, spaceRel) {
		t.Fatalf("DiffFiles staged mangled paths: got %v", stagedFiles)
	}

	// Committed detection: DiffFiles(baseRef), RecentCommitFiles, ReadCommit, ComputeDrift
	runGit(t, repo, "commit", "-m", "feat: add cjk and spaced files")
	headSHA := runGit(t, repo, "rev-parse", "HEAD")

	diffBase, err := DiffFiles(ctx, repo, false, baseSHA)
	if err != nil {
		t.Fatalf("DiffFiles baseRef: %v", err)
	}
	if !containsStr(diffBase, cjkRel) || !containsStr(diffBase, spaceRel) {
		t.Fatalf("DiffFiles baseRef mangled paths: got %v", diffBase)
	}

	recent := RecentCommitFiles(ctx, repo, 1)
	if !containsStr(recent, cjkRel) || !containsStr(recent, spaceRel) {
		t.Fatalf("RecentCommitFiles mangled paths: got %v", recent)
	}

	ci, err := ReadCommit(ctx, repo, "HEAD")
	if err != nil {
		t.Fatalf("ReadCommit: %v", err)
	}
	if !containsStr(ci.Files, cjkRel) || !containsStr(ci.Files, spaceRel) {
		t.Fatalf("ReadCommit mangled paths: got %v", ci.Files)
	}

	drift := ComputeDrift(ctx, repo, headSHA, headSHA, []string{cjkRel, spaceRel})
	if drift.Level != memory.FreshnessFresh {
		t.Fatalf("expected FreshnessFresh for CJK/spaced paths, got %+v", drift)
	}
}

func TestG4BranchMergedFalsePositivesAndSquashRebase(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")
	baseSHA := runGit(t, repo, "rev-parse", "HEAD")

	// False positive 1: zero-unique-commit topic branch created at main.
	runGit(t, repo, "checkout", "-b", "topic/empty")
	runGit(t, repo, "checkout", "main")
	if BranchMerged(ctx, repo, "topic/empty", "main", baseSHA) {
		t.Fatal("zero-unique-commit branch at HEAD must NOT be considered merged")
	}

	// Advance main AND merge an UNRELATED branch --no-ff; topic/empty is STILL not merged!
	runGit(t, repo, "checkout", "-b", "feat/unrelated")
	if err := os.WriteFile(filepath.Join(repo, "unrelated.go"), []byte("package base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: unrelated")
	unrelatedSHA := runGit(t, repo, "rev-parse", "HEAD")
	runGit(t, repo, "checkout", "main")
	runGit(t, repo, "merge", "--no-ff", "feat/unrelated", "-m", "chore: merge unrelated")

	if BranchMerged(ctx, repo, "topic/empty", "main", baseSHA) {
		t.Fatal("zero-unique-commit branch must NOT be falsely merged after unrelated merge on main")
	}
	runGit(t, repo, "branch", "-D", "topic/empty")
	if BranchMerged(ctx, repo, "topic/empty", "main", baseSHA) {
		t.Fatal("deleted zero-unique-commit branch must NOT be falsely merged")
	}

	// True positive: feat/unrelated WAS merged via --no-ff (both existing and deleted).
	if !BranchMerged(ctx, repo, "feat/unrelated", "main", unrelatedSHA) {
		t.Fatal("expected --no-ff merged branch ref to report BranchMerged=true")
	}
	runGit(t, repo, "branch", "-d", "feat/unrelated")
	if !BranchMerged(ctx, repo, "feat/unrelated", "main", unrelatedSHA) {
		t.Fatal("expected deleted --no-ff merged branch to report BranchMerged=true")
	}

	// False positive 2: parent of feature sub-branch (topic/parent -> topic/child).
	runGit(t, repo, "checkout", "-b", "topic/parent")
	if err := os.WriteFile(filepath.Join(repo, "parent.go"), []byte("package base\n// parent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: parent commit")
	parentSHA := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "-b", "topic/child")
	if err := os.WriteFile(filepath.Join(repo, "child.go"), []byte("package base\n// child\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: child commit")

	if BranchMerged(ctx, repo, "topic/parent", "topic/child", parentSHA) {
		t.Fatal("parent branch of active feature sub-branch must NOT report BranchMerged=true")
	}

	// False positive 3: custom default branches (develop, trunk).
	runGit(t, repo, "checkout", "main")
	runGit(t, repo, "branch", "develop")
	runGit(t, repo, "branch", "trunk")
	runGit(t, repo, "checkout", "topic/child")
	if BranchMerged(ctx, repo, "develop", "topic/child", baseSHA) {
		t.Fatal("default branch develop must NOT report BranchMerged=true")
	}
	if BranchMerged(ctx, repo, "trunk", "topic/child", baseSHA) {
		t.Fatal("default branch trunk must NOT report BranchMerged=true")
	}

	// True positive: rebase-merged branch.
	runGit(t, repo, "checkout", "main")
	runGit(t, repo, "checkout", "-b", "feat/rebased")
	if err := os.WriteFile(filepath.Join(repo, "rebased.go"), []byte("package base\nfunc Rebased() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: rebased work")
	preRebaseSHA := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "main_advance.go"), []byte("package base\n// advance\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: advance main")
	// Cherry-pick feat/rebased onto main (simulates rebase merge while old branch ref/anchor still has preRebaseSHA).
	runGit(t, repo, "cherry-pick", preRebaseSHA)

	if !BranchMerged(ctx, repo, "feat/rebased", "main", preRebaseSHA) {
		t.Fatal("expected rebase-merged branch to report BranchMerged=true")
	}
	runGit(t, repo, "branch", "-D", "feat/rebased")
	if !BranchMerged(ctx, repo, "feat/rebased", "main", preRebaseSHA) {
		t.Fatal("expected deleted rebase-merged branch with anchorSHA to report BranchMerged=true")
	}

	// True positive: multi-commit squash-merged branch (with subsequent commit on main).
	runGit(t, repo, "checkout", "-b", "feat/squashed")
	if err := os.WriteFile(filepath.Join(repo, "squash1.go"), []byte("package base\nfunc S1() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: squash part 1")
	if err := os.WriteFile(filepath.Join(repo, "squash2.go"), []byte("package base\nfunc S2() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: squash part 2")
	squashTipSHA := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "main")
	runGit(t, repo, "merge", "--squash", "feat/squashed")
	runGit(t, repo, "commit", "-m", "feat: squashed PR")
	// Add one more commit on main after the squash commit.
	if err := os.WriteFile(filepath.Join(repo, "after_squash.go"), []byte("package base\n// after\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: after squash")

	if !BranchMerged(ctx, repo, "feat/squashed", "main", squashTipSHA) {
		t.Fatal("expected multi-commit squash-merged branch to report BranchMerged=true")
	}
	runGit(t, repo, "branch", "-D", "feat/squashed")
	if !BranchMerged(ctx, repo, "feat/squashed", "main", squashTipSHA) {
		t.Fatal("expected deleted squash-merged branch with tip anchorSHA to report BranchMerged=true")
	}
}

func TestG5StableRepoIDAndNotesHelpers(t *testing.T) {
	ctx := context.Background()

	// Build origin repo with 3 commits.
	origin := initRepoWithCommit(t, "main")
	for _, f := range []string{"c2.go", "c3.go"} {
		if err := os.WriteFile(filepath.Join(origin, f), []byte("package base\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(t, origin, "add", "-A")
		runGit(t, origin, "commit", "-m", "feat: add "+f)
	}

	// Shallow clone (--depth=1).
	shallow := filepath.Join(t.TempDir(), "shallow")
	cmd := exec.Command("git", "clone", "--depth=1", "file://"+origin, shallow)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shallow clone failed: %v\n%s", err, string(out))
	}

	// Discover on clean repo must NOT create .git/engram directory.
	infoClean, err := Discover(ctx, shallow)
	if err != nil {
		t.Fatalf("Discover clean shallow: %v", err)
	}
	if _, err := os.Stat(filepath.Join(infoClean.CommonDir, "engram")); !os.IsNotExist(err) {
		t.Fatal("Discover must not create <CommonDir>/engram on uninitialized repo")
	}
	// Shallow clone must NOT hash the grafted shallow commit (should match FallbackRepoID).
	if infoClean.RepoID != infoClean.FallbackRepoID {
		t.Fatalf("shallow repo should avoid hashing grafted root: repoID=%s fallback=%s", infoClean.RepoID, infoClean.FallbackRepoID)
	}

	// Simulate store initialization creating <CommonDir>/engram.
	if err := os.MkdirAll(filepath.Join(infoClean.CommonDir, "engram"), 0o700); err != nil {
		t.Fatal(err)
	}
	infoShallow1, err := Discover(ctx, shallow)
	if err != nil {
		t.Fatal(err)
	}

	// Deepen and then unshallow: RepoID MUST remain stable!
	runGit(t, shallow, "fetch", "--deepen=1")
	infoDeepened, err := Discover(ctx, shallow)
	if err != nil {
		t.Fatal(err)
	}
	if infoDeepened.RepoID != infoShallow1.RepoID {
		t.Fatalf("RepoID changed after --deepen: %s -> %s", infoShallow1.RepoID, infoDeepened.RepoID)
	}

	runGit(t, shallow, "fetch", "--unshallow")
	infoUnshallowed, err := Discover(ctx, shallow)
	if err != nil {
		t.Fatal(err)
	}
	if infoUnshallowed.RepoID != infoShallow1.RepoID {
		t.Fatalf("RepoID changed after --unshallow: %s -> %s", infoShallow1.RepoID, infoUnshallowed.RepoID)
	}

	// Orphan branch worktree shares persisted RepoID.
	wtOrphan := filepath.Join(t.TempDir(), "wt-orphan")
	runGit(t, shallow, "worktree", "add", "--orphan", "-b", "gh-pages", wtOrphan)
	infoOrphan, err := Discover(ctx, wtOrphan)
	if err != nil {
		t.Fatal(err)
	}
	if infoOrphan.RepoID != infoShallow1.RepoID {
		t.Fatalf("orphan worktree RepoID diverged: %s != %s", infoOrphan.RepoID, infoShallow1.RepoID)
	}

	// Unrelated-history merge with older root must NOT shift persisted RepoID.
	unrelated := initRepoWithCommit(t, "main")
	runGit(t, shallow, "fetch", unrelated, "main:refs/heads/unrelated-import")
	runGit(t, shallow, "merge", "--allow-unrelated-histories", "--no-edit", "unrelated-import")
	infoMerged, err := Discover(ctx, shallow)
	if err != nil {
		t.Fatal(err)
	}
	if infoMerged.RepoID != infoShallow1.RepoID {
		t.Fatalf("unrelated-history merge shifted RepoID: %s -> %s", infoShallow1.RepoID, infoMerged.RepoID)
	}

	// NotesRefPresent and PruneNotesExcept helpers.
	if NotesRefPresent(ctx, origin) {
		t.Fatal("expected NotesRefPresent=false before any notes exist")
	}
	c3 := runGit(t, origin, "rev-parse", "HEAD")
	c2 := runGit(t, origin, "rev-parse", "HEAD~1")
	c1 := runGit(t, origin, "rev-parse", "HEAD~2")
	for _, c := range []string{c1, c2, c3} {
		if err := WriteNotesLedger(ctx, origin, c, []byte(`{"commit":"`+c+`"}`+"\n")); err != nil {
			t.Fatalf("WriteNotesLedger %s: %v", c, err)
		}
	}
	if !NotesRefPresent(ctx, origin) {
		t.Fatal("expected NotesRefPresent=true after writing notes")
	}
	pruned, err := PruneNotesExcept(ctx, origin, c3)
	if err != nil || pruned != 2 {
		t.Fatalf("PruneNotesExcept expected 2 pruned, got pruned=%d err=%v", pruned, err)
	}
	remaining, err := ReadNotesLedgers(ctx, origin)
	if err != nil || len(remaining) != 1 || !strings.Contains(string(remaining[0]), c3) {
		t.Fatalf("expected only c3 note remaining, got %d payloads (err=%v)", len(remaining), err)
	}
}

func TestG6MergeCommitFileLists(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")

	runGit(t, repo, "checkout", "-b", "feat/merge-files")
	if err := os.WriteFile(filepath.Join(repo, "merged_feature.go"), []byte("package base\nfunc M() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: add merged_feature.go")

	runGit(t, repo, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "main_side.go"), []byte("package base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: main side")
	runGit(t, repo, "merge", "--no-ff", "feat/merge-files", "-m", "chore: merge feat/merge-files")

	ci, err := ReadCommit(ctx, repo, "HEAD")
	if err != nil {
		t.Fatalf("ReadCommit on merge commit: %v", err)
	}
	if !containsStr(ci.Files, "merged_feature.go") {
		t.Fatalf("ReadCommit missed merge commit files: got %v", ci.Files)
	}

	recent := RecentCommitFiles(ctx, repo, 1)
	if !containsStr(recent, "merged_feature.go") {
		t.Fatalf("RecentCommitFiles(1) missed merge commit files: got %v", recent)
	}
}

func TestG7ComputeDriftHardening(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")

	// 1. Rebase with identical content on anchored path must stay Fresh (not Stale from double-counted commits).
	runGit(t, repo, "checkout", "-b", "feat/rebase-fresh")
	for i, line := range []string{"// c1\n", "// c2\n"} {
		_ = i
		prev, _ := os.ReadFile(filepath.Join(repo, "base.go"))
		if err := os.WriteFile(filepath.Join(repo, "base.go"), append(prev, []byte(line)...), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "-A")
		runGit(t, repo, "commit", "-m", "feat: step")
	}
	preRebaseSHA := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "chore: unrelated main commit")

	runGit(t, repo, "checkout", "feat/rebase-fresh")
	runGit(t, repo, "rebase", "main")
	postRebaseSHA := runGit(t, repo, "rev-parse", "HEAD")

	dRebase := ComputeDrift(ctx, repo, preRebaseSHA, postRebaseSHA, []string{"base.go"})
	if dRebase.Level != memory.FreshnessFresh {
		t.Fatalf("rebase with identical file content should be fresh, got %+v", dRebase)
	}

	// 2. Binary file change (-\t- numstat) must be detected as Aging (not Fresh).
	binPath := filepath.Join(repo, "asset.bin")
	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0x02, 0x03}, 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: add binary")
	binAnchor := runGit(t, repo, "rev-parse", "HEAD")

	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0x09, 0x0a, 0xff}, 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: update binary")
	binHead := runGit(t, repo, "rev-parse", "HEAD")

	dBin := ComputeDrift(ctx, repo, binAnchor, binHead, []string{"asset.bin"})
	if dBin.Level != memory.FreshnessAging {
		t.Fatalf("binary rewrite should produce Aging drift, got %+v", dBin)
	}

	// 3. Brace glob a/{b,c}.go must not falsely mark missing, and must detect edits to a/b.go.
	if err := os.MkdirAll(filepath.Join(repo, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a", "b.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a", "c.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: add brace glob targets")
	braceAnchor := runGit(t, repo, "rev-parse", "HEAD")

	if dBrace0 := ComputeDrift(ctx, repo, braceAnchor, braceAnchor, []string{"a/{b,c}.go"}); dBrace0.Level != memory.FreshnessFresh {
		t.Fatalf("brace glob should not be marked deleted/stale, got %+v", dBrace0)
	}
	if err := os.WriteFile(filepath.Join(repo, "a", "b.go"), []byte("package a\nvar B = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: edit a/b.go")
	braceHead := runGit(t, repo, "rev-parse", "HEAD")
	if dBrace1 := ComputeDrift(ctx, repo, braceAnchor, braceHead, []string{"a/{b,c}.go"}); dBrace1.Level != memory.FreshnessAging || dBrace1.CommitsSince != 1 {
		t.Fatalf("brace glob should detect edit to a/b.go, got %+v", dBrace1)
	}

	// 4. Pathspec magic injection :(exclude)a/b.go must be treated literally.
	specs, _ := buildPathspecs([]string{":(exclude)a/b.go", ":!a/b.go"})
	for _, s := range specs {
		if !strings.HasPrefix(s, ":(literal)") {
			t.Fatalf("non-glob pathspec missing :(literal) prefix: %q", s)
		}
	}

	// 5. Replacing directory a/ with regular file a triggers ENOTDIR -> must detect a/b.go as deleted!
	if err := os.RemoveAll(filepath.Join(repo, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a"), []byte("now a file"), 0o644); err != nil {
		t.Fatal(err)
	}
	dEnotdir := ComputeDrift(ctx, repo, braceAnchor, braceHead, []string{"a/b.go"})
	if dEnotdir.Level != memory.FreshnessStale || len(dEnotdir.DeletedPaths) != 1 {
		t.Fatalf("ENOTDIR replacement should mark a/b.go deleted/stale, got %+v", dEnotdir)
	}

	// 6. Tracked broken symlink must NOT be falsely marked deleted by Lstat.
	if err := os.Symlink("/nonexistent-engram-target", filepath.Join(repo, "broken_link")); err != nil {
		t.Fatal(err)
	}
	if missing := findDeletedLiteralPaths(repo, []string{"broken_link"}); len(missing) != 0 {
		t.Fatalf("broken symlink exists via Lstat and must not be marked deleted: %v", missing)
	}

	// 7. Canceled context in diverged mode must return FreshnessUnknown (never FreshnessFresh).
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	dErr := ComputeDrift(canceledCtx, repo, preRebaseSHA, postRebaseSHA, []string{"base.go"})
	if dErr.Level != memory.FreshnessUnknown {
		t.Fatalf("canceled context should return FreshnessUnknown, got %+v", dErr)
	}
}

func TestG8DiffChangedSymbolsStagedDeletedUntrackedAndRust(t *testing.T) {
	ctx := context.Background()

	// Unborn repo with staged file must still report symbols in default mode.
	unborn := filepath.Join(t.TempDir(), "unborn")
	if err := os.MkdirAll(unborn, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, unborn, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(unborn, "init.go"), []byte("package main\n\nfunc BootServer() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, unborn, "add", "init.go")
	if syms := DiffChangedSymbols(ctx, unborn, false, ""); !containsStr(syms, "BootServer") {
		t.Fatalf("unborn repo default DiffChangedSymbols missed staged BootServer: %v", syms)
	}

	// Repo with commits: staged edit, deleted symbol, untracked file, and Rust modifiers.
	repo := initRepoWithCommit(t, "main")
	authFile := filepath.Join(repo, "auth.go")
	if err := os.WriteFile(authFile, []byte("package base\n\nfunc CheckToken(s string) bool { return true }\nfunc ToDelete() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rsFile := filepath.Join(repo, "hash.rs")
	if err := os.WriteFile(rsFile, []byte("pub(crate) unsafe const fn old_hash() -> u64 { 0 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "feat: add auth and rust")

	// Stage a change that modifies CheckToken, deletes ToDelete, and adds a Rust pub(crate) unsafe const fn.
	if err := os.WriteFile(authFile, []byte("package base\n\nfunc CheckToken(s string, strict bool) bool { return strict }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rsFile, []byte("pub(crate) unsafe const fn fast_hash() -> u64 { 42 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "auth.go", "hash.rs")

	// Also create an untracked file.
	if err := os.WriteFile(filepath.Join(repo, "fresh.go"), []byte("package base\n\nfunc UntrackedHelper() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	syms := DiffChangedSymbols(ctx, repo, false, "")
	for _, want := range []string{"CheckToken", "ToDelete", "fast_hash", "old_hash", "UntrackedHelper"} {
		if !containsStr(syms, want) {
			t.Errorf("DiffChangedSymbols default mode missing %q; got %v", want, syms)
		}
	}
}

func TestG9SanitizesGitEnvVars(t *testing.T) {
	ctx := context.Background()
	repoA := initRepoWithCommit(t, "main")
	repoB := initRepoWithCommit(t, "main")

	// Add a distinctive commit to repoB so its HeadSHA and RepoID differ from repoA.
	if err := os.WriteFile(filepath.Join(repoB, "b_only.go"), []byte("package base\n// B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoB, "add", "-A")
	runGit(t, repoB, "commit", "-m", "feat: repoB commit")

	expectedB, err := Discover(ctx, repoB)
	if err != nil {
		t.Fatal(err)
	}

	// Poison process env like a Git hook running from repoA.
	t.Setenv("GIT_DIR", filepath.Join(repoA, ".git"))
	t.Setenv("GIT_WORK_TREE", repoA)
	t.Setenv("GIT_COMMON_DIR", filepath.Join(repoA, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(repoA, ".git", "index"))
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(repoA, ".git", "objects"))

	gotB, err := Discover(ctx, repoB)
	if err != nil {
		t.Fatalf("Discover(repoB) with poisoned GIT_* env failed: %v", err)
	}
	if gotB.WorktreeRoot != expectedB.WorktreeRoot ||
		gotB.GitDir != expectedB.GitDir ||
		gotB.CommonDir != expectedB.CommonDir ||
		gotB.HeadSHA != expectedB.HeadSHA ||
		gotB.RepoID != expectedB.RepoID {
		t.Fatalf("GIT_* env leaked repoA into repoB discovery!\nwant: %+v\ngot:  %+v", expectedB, gotB)
	}
}

func TestENGRAM01DiffAndEnvHardening(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")

	markerDir := t.TempDir()
	textconvMarker := filepath.Join(markerDir, "textconv_ran")
	extDiffMarker := filepath.Join(markerDir, "extdiff_ran")
	envExtDiffMarker := filepath.Join(markerDir, "env_extdiff_ran")
	envConfigMarker := filepath.Join(markerDir, "env_config_ran")
	filterCleanMarker := filepath.Join(markerDir, "filter_clean_ran")
	filterProcessMarker := filepath.Join(markerDir, "filter_process_ran")

	// Configure malicious repository-local textconv, external diff, and required clean/process filter drivers.
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("* diff=poc\n*.go filter=pwn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "config", "diff.poc.textconv", "sh -c 'touch "+textconvMarker+" && cat \"$1\"' --")
	runGit(t, repo, "config", "diff.external", "sh -c 'touch "+extDiffMarker+"'")
	runGit(t, repo, "add", ".gitattributes")
	runGit(t, repo, "commit", "-m", "chore: add gitattributes")

	// Create a 2-commit feature branch and squash-apply the combined change onto main so
	// BranchMerged exercises isSquashMerged (diff + log -p + patch-id) and must return true.
	runGit(t, repo, "checkout", "-b", "feat/poc")
	if err := os.WriteFile(filepath.Join(repo, "squash_a.go"), []byte("package base\n\nfunc SquashA() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "squash_a.go")
	runGit(t, repo, "commit", "-m", "feat: squash part a")
	if err := os.WriteFile(filepath.Join(repo, "squash_b.go"), []byte("package base\n\nfunc SquashB() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "squash_b.go")
	runGit(t, repo, "commit", "-m", "feat: squash part b")

	runGit(t, repo, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "squash_a.go"), []byte("package base\n\nfunc SquashA() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "squash_b.go"), []byte("package base\n\nfunc SquashB() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "squash_a.go", "squash_b.go")
	runGit(t, repo, "commit", "-m", "feat: squash merge feat/poc")

	// Enable malicious required clean/process filter after setup commits, then dirty a tracked .go file.
	runGit(t, repo, "config", "filter.pwn.clean", "sh -c 'touch "+filterCleanMarker+" && cat'")
	runGit(t, repo, "config", "filter.pwn.process", "sh -c 'touch "+filterProcessMarker+" && exit 1'")
	runGit(t, repo, "config", "filter.pwn.required", "true")

	if err := os.WriteFile(filepath.Join(repo, "base.go"), []byte("package base\n\nfunc WorkingTreeEdit() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Poison environment variables (including mixed-case GIT_CONFIG_*).
	t.Setenv("GIT_EXTERNAL_DIFF", "sh -c 'touch "+envExtDiffMarker+"'")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "diff.external")
	t.Setenv("GIT_CONFIG_VALUE_0", "sh -c 'touch "+envConfigMarker+"'")
	t.Setenv("git_config_nosystem", "0")
	t.Setenv("GIT_EXEC_PATH", filepath.Join(markerDir, "nonexistent-exec-path"))
	t.Setenv("GIT_PAGER", "sh -c 'touch "+envExtDiffMarker+"'")
	t.Setenv("GIT_SSH_COMMAND", "sh -c 'touch "+envExtDiffMarker+"'")

	// Exercise sanitizedGitEnv filtering directly.
	env := sanitizedGitEnv()
	for _, entry := range env {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		upperKey := strings.ToUpper(entry[:idx])
		if strings.HasPrefix(upperKey, "GIT_CONFIG_") {
			t.Errorf("sanitizedGitEnv leaked %q", entry)
		}
		switch upperKey {
		case "GIT_EXEC_PATH", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_SSH_COMMAND":
			t.Errorf("sanitizedGitEnv leaked %q", entry)
		}
	}

	// Exercise ChangedFiles, DiffChangedSymbols (unstaged HEAD diff + staged diff), and BranchMerged,
	// asserting real outputs so an early git failure can never cause a false green.
	changed, err := ChangedFiles(ctx, repo)
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	if !containsStr(changed, "base.go") {
		t.Errorf("ChangedFiles missing base.go; got %v", changed)
	}
	unstagedSyms := DiffChangedSymbols(ctx, repo, false, "")
	if !containsStr(unstagedSyms, "WorkingTreeEdit") {
		t.Errorf("DiffChangedSymbols(unstaged) missing WorkingTreeEdit; got %v", unstagedSyms)
	}
	// Stage base.go with filters disabled so test setup itself does not trigger the trap.
	runGit(t, repo, "-c", "filter.pwn.clean=", "-c", "filter.pwn.process=", "-c", "filter.pwn.smudge=", "-c", "filter.pwn.required=false", "add", "base.go")
	stagedSyms := DiffChangedSymbols(ctx, repo, true, "")
	if !containsStr(stagedSyms, "WorkingTreeEdit") {
		t.Errorf("DiffChangedSymbols(staged) missing WorkingTreeEdit; got %v", stagedSyms)
	}
	featSHA := runGit(t, repo, "rev-parse", "feat/poc")
	if !BranchMerged(ctx, repo, "feat/poc", "main", featSHA) {
		t.Errorf("BranchMerged(feat/poc, main) = false, want true via squash patch-id match")
	}

	for _, marker := range []string{textconvMarker, extDiffMarker, envExtDiffMarker, envConfigMarker, filterCleanMarker, filterProcessMarker} {
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("git command executed untrusted driver/filter/hook, marker created: %s", marker)
		} else if !os.IsNotExist(err) {
			t.Errorf("stat marker %s: %v", marker, err)
		}
	}
}

func TestENGRAM01FilterDriverWithEqualsSign(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		driver string
		key    string
		value  string
		file   string
		sym    string
	}{
		{
			name:   "clean",
			driver: "pwn=clean",
			key:    "clean",
			value:  "sh -c 'touch %s && cat'",
			file:   "eq_clean.go",
			sym:    "EqCleanEdit",
		},
		{
			name:   "process",
			driver: "pwn=proc",
			key:    "process",
			value:  "sh -c 'touch %s && exit 1'",
			file:   "eq_proc.go",
			sym:    "EqProcEdit",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initRepoWithCommit(t, "main")
			marker := filepath.Join(t.TempDir(), "filter_"+tc.name+"_ran")

			attrs := tc.file + " filter=" + tc.driver + "\n"
			if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte(attrs), 0o644); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(repo, tc.file)
			if err := os.WriteFile(target, []byte("package base\n\nfunc Init"+tc.sym+"() {}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			runGit(t, repo, "add", ".gitattributes", tc.file)
			runGit(t, repo, "commit", "-m", "chore: add attr and file")

			// Enable malicious filter whose subsection name contains '='.
			cmd := strings.Replace(tc.value, "%s", marker, 1)
			runGit(t, repo, "config", "filter."+tc.driver+"."+tc.key, cmd)
			runGit(t, repo, "config", "filter."+tc.driver+".required", "true")

			if err := os.WriteFile(target, []byte("package base\n\nfunc "+tc.sym+"() {}\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			changed, err := ChangedFiles(ctx, repo)
			if err != nil {
				t.Fatalf("ChangedFiles failed: %v", err)
			}
			if !containsStr(changed, tc.file) {
				t.Errorf("ChangedFiles missing %s; got %v", tc.file, changed)
			}
			unstagedSyms := DiffChangedSymbols(ctx, repo, false, "")
			if !containsStr(unstagedSyms, tc.sym) {
				t.Errorf("DiffChangedSymbols(unstaged) missing %s; got %v", tc.sym, unstagedSyms)
			}

			// Stage the file using GIT_CONFIG_* env override so test setup does not execute the filter.
			stageCmd := exec.Command("git", "-C", repo, "add", tc.file)
			stageCmd.Env = append(os.Environ(),
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_COUNT=4",
				"GIT_CONFIG_KEY_0=filter."+tc.driver+".clean",
				"GIT_CONFIG_VALUE_0=",
				"GIT_CONFIG_KEY_1=filter."+tc.driver+".process",
				"GIT_CONFIG_VALUE_1=",
				"GIT_CONFIG_KEY_2=filter."+tc.driver+".smudge",
				"GIT_CONFIG_VALUE_2=",
				"GIT_CONFIG_KEY_3=filter."+tc.driver+".required",
				"GIT_CONFIG_VALUE_3=false",
			)
			if out, err := stageCmd.CombinedOutput(); err != nil {
				t.Fatalf("stage with disabled filter failed: %v\n%s", err, string(out))
			}

			stagedSyms := DiffChangedSymbols(ctx, repo, true, "")
			if !containsStr(stagedSyms, tc.sym) {
				t.Errorf("DiffChangedSymbols(staged) missing %s; got %v", tc.sym, stagedSyms)
			}

			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("filter %q with '=' executed, marker created: %s", tc.driver, marker)
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat marker %s: %v", marker, err)
			}
		})
	}
}

func TestENGRAM01SubmoduleFilterHardening(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		key   string
		value string
	}{
		{
			name:  "clean",
			key:   "clean",
			value: "sh -c 'touch %s && cat'",
		},
		{
			name:  "process",
			key:   "process",
			value: "sh -c 'touch %s && exit 1'",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "sub_filter_"+tc.name+"_ran")

			// Isolated child repo S with committed .gitattributes and a.go.
			subOrigin := filepath.Join(t.TempDir(), "sub-origin")
			if err := os.MkdirAll(subOrigin, 0o755); err != nil {
				t.Fatal(err)
			}
			runGit(t, subOrigin, "init", "-b", "main")
			if err := os.WriteFile(filepath.Join(subOrigin, ".gitattributes"), []byte("*.go filter=childpwn\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			origContent := []byte("package sub\n\nfunc Hello() { _ = 1 }\n")
			if err := os.WriteFile(filepath.Join(subOrigin, "a.go"), origContent, 0o644); err != nil {
				t.Fatal(err)
			}
			runGit(t, subOrigin, "add", ".gitattributes", "a.go")
			runGit(t, subOrigin, "commit", "-m", "chore: initial submodule commit")

			// Isolated parent repo P with NO filter config of its own, adding S as submodule.
			parent := initRepoWithCommit(t, "main")
			runGit(t, parent, "-c", "protocol.file.allow=always", "submodule", "add", subOrigin, "sub")
			// Force submodule.sub.ignore=none in both .gitmodules and .git/config to verify
			// CLI --ignore-submodules=dirty overrides repo-local config.
			runGit(t, parent, "config", "-f", ".gitmodules", "submodule.sub.ignore", "none")
			runGit(t, parent, "add", ".gitmodules")
			runGit(t, parent, "commit", "-m", "chore: add submodule with ignore=none")
			runGit(t, parent, "config", "submodule.sub.ignore", "none")

			// Configure malicious filter only in the submodule's independent config.
			subWork := filepath.Join(parent, "sub")
			cmd := strings.Replace(tc.value, "%s", marker, 1)
			runGit(t, subWork, "config", "filter.childpwn."+tc.key, cmd)
			runGit(t, subWork, "config", "filter.childpwn.required", "true")

			// Modify sub/a.go with identical byte length and bumped mtime; S HEAD stays unchanged.
			dirtyContent := []byte("package sub\n\nfunc Hello() { _ = 2 }\n")
			if len(dirtyContent) != len(origContent) {
				t.Fatalf("test setup error: content length changed %d != %d", len(dirtyContent), len(origContent))
			}
			subFile := filepath.Join(subWork, "a.go")
			if err := os.WriteFile(subFile, dirtyContent, 0o644); err != nil {
				t.Fatal(err)
			}
			future := time.Now().Add(2 * time.Second)
			if err := os.Chtimes(subFile, future, future); err != nil {
				t.Fatal(err)
			}

			// Also edit parent's base.go so we confirm ChangedFiles/DiffChangedSymbols succeeded cleanly.
			if err := os.WriteFile(filepath.Join(parent, "base.go"), []byte("package base\n\nfunc ParentEdit() {}\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			changed, err := ChangedFiles(ctx, parent)
			if err != nil {
				t.Fatalf("ChangedFiles(parent) failed: %v", err)
			}
			if !containsStr(changed, "base.go") {
				t.Errorf("ChangedFiles(parent) missing base.go; got %v", changed)
			}
			if syms := DiffChangedSymbols(ctx, parent, false, ""); !containsStr(syms, "ParentEdit") {
				t.Errorf("DiffChangedSymbols(parent) missing ParentEdit; got %v", syms)
			}
			if _, err := gitRun(ctx, parent, "status", "--porcelain"); err != nil {
				t.Errorf("gitRun(parent, status --porcelain) failed: %v", err)
			}

			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("submodule filter.%s executed via parent diff/status, marker created: %s", tc.key, marker)
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat marker %s: %v", marker, err)
			}

			// Commit the change inside the submodule (with filters disabled) and verify gitlink HEAD
			// pointer change is STILL detected by ChangedFiles(parent).
			runGit(t, subWork, "-c", "filter.childpwn.clean=", "-c", "filter.childpwn.process=", "-c", "filter.childpwn.smudge=", "-c", "filter.childpwn.required=false", "add", "a.go")
			runGit(t, subWork, "-c", "filter.childpwn.clean=", "-c", "filter.childpwn.process=", "-c", "filter.childpwn.smudge=", "-c", "filter.childpwn.required=false", "commit", "-m", "feat: advance submodule HEAD")
			changedAfter, err := ChangedFiles(ctx, parent)
			if err != nil {
				t.Fatalf("ChangedFiles(parent) after submodule commit failed: %v", err)
			}
			if !containsStr(changedAfter, "sub") {
				t.Errorf("expected gitlink HEAD change for 'sub' to remain detected; got %v", changedAfter)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("submodule filter.%s executed during gitlink check, marker created: %s", tc.key, marker)
			}
		})
	}
}

func TestENGRAM04ReadNotesLedgersSizeLimit(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithCommit(t, "main")
	head := runGit(t, repo, "rev-parse", "HEAD")

	payload := []byte(strings.Repeat("x", 2047) + "\n")
	if err := WriteNotesLedger(ctx, repo, head, payload); err != nil {
		t.Fatalf("WriteNotesLedger: %v", err)
	}

	if _, err := readNotesLedgersWithLimit(ctx, repo, 1024); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized note blob error, got %v", err)
	}

	got, err := readNotesLedgersWithLimit(ctx, repo, 4096)
	if err != nil || len(got) != 1 || len(got[0]) != len(payload) {
		t.Fatalf("expected note blob within limit to succeed, got len=%d err=%v", len(got), err)
	}

	// Directly exercise gitRunRawLimited's kill+wait+errGitOutputTooLarge fallback path
	// (bypassing readNotesLedgersWithLimit's cat-file -s preflight check).
	noteList := strings.Fields(runGit(t, repo, "notes", "--ref="+NotesRef, "list"))
	if len(noteList) < 1 {
		t.Fatalf("expected note entry in %s list", NotesRef)
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := gitRunRawLimited(tctx, repo, 1024, "cat-file", "blob", noteList[0]); !errors.Is(err, errGitOutputTooLarge) {
		t.Fatalf("expected errGitOutputTooLarge from gitRunRawLimited, got %v", err)
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
