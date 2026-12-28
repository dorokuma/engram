package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
)

func connectMCP(t *testing.T, cfg Config) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	srv := NewServer(cfg)
	t1, t2 := mcp.NewInMemoryTransports()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvSess.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "hardening-client", Version: "0.2"}, nil)
	sess, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func callEngram(t *testing.T, sess *mcp.ClientSession, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "engram", Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%v) transport error: %v", args["action"], err)
	}
	return res
}

//  1. [P0 #7-2] MCP project_path & DBOverride isolation, same-repo symlink/subdir/trailing-slash preservation,
//     relative path rejection, clone DB isolation, and RestrictToDefaultRepo confinement.
func TestHardeningMCPProjectPathAndDBOverrideIsolation(t *testing.T) {
	ctx := context.Background()
	repoA := initRepo(t)
	// Clone repoA -> repoClone shares identical root commit (same RepoID!) but DIFFERENT Git CommonDir!
	repoClone := filepath.Join(t.TempDir(), "cloneA")
	cmd := exec.Command("git", "clone", repoA, repoClone)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone failed: %v\n%s", err, string(out))
	}

	customDB := filepath.Join(t.TempDir(), "custom-a", "engram.db")

	// Start with DefaultWorkDir="" (relying on os.Getwd() == repoA) AND DBOverride=customDB!
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	sess := connectMCP(t, Config{DefaultWorkDir: "", DBOverride: customDB})

	// Record into default repoA -> must write to customDB.
	resA := callEngram(t, sess, map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "CustomDB repoA secretless invariant", "paths": []string{"internal/api/**"},
	})
	if resA.IsError {
		t.Fatalf("record repoA failed: %s", extractText(resA))
	}

	// Same-repo trailing slash, subdir, and symlink MUST preserve customDB!
	symlinkA := filepath.Join(t.TempDir(), "link-repoA")
	if err := os.Symlink(repoA, symlinkA); err != nil {
		t.Fatal(err)
	}
	for _, samePath := range []string{repoA + string(os.PathSeparator), filepath.Join(repoA, "internal", "api"), symlinkA} {
		listRes := callEngram(t, sess, map[string]any{"action": "list", "project_path": samePath})
		if listRes.IsError || !strings.Contains(extractText(listRes), "CustomDB repoA") {
			t.Fatalf("expected DBOverride preserved for same-repo path %q, got err=%v text=%s", samePath, listRes.IsError, extractText(listRes))
		}
	}

	// Relative project_path MUST be rejected!
	relRes := callEngram(t, sess, map[string]any{"action": "list", "project_path": "../cloneA"})
	if !relRes.IsError || !strings.Contains(extractText(relRes), "absolute path") {
		t.Fatalf("expected relative project_path rejection, got err=%v text=%s", relRes.IsError, extractText(relRes))
	}

	// Cross-repo clone (identical root commit / RepoID!) MUST clear DBOverride and NOT read/write customDB!
	resClone := callEngram(t, sess, map[string]any{
		"action": "record", "project_path": repoClone, "kind": "decision",
		"summary": "Clone-only decision", "paths": []string{"internal/api/**"},
	})
	if resClone.IsError {
		t.Fatalf("record repoClone failed: %s", extractText(resClone))
	}
	listA := callEngram(t, sess, map[string]any{"action": "list"})
	if strings.Contains(extractText(listA), "Clone-only decision") {
		t.Fatalf("cross-repo DBOverride bleed into repoA customDB! output:\n%s", extractText(listA))
	}
	listClone := callEngram(t, sess, map[string]any{"action": "list", "project_path": repoClone})
	if strings.Contains(extractText(listClone), "CustomDB repoA") {
		t.Fatalf("repoClone read repoA customDB! output:\n%s", extractText(listClone))
	}

	// RestrictToDefaultRepo=true MUST reject cross-repo project_path while allowing same-repo subdir.
	pinnedSess := connectMCP(t, Config{DefaultWorkDir: repoA, DBOverride: customDB, RestrictToDefaultRepo: true})
	if okRes := callEngram(t, pinnedSess, map[string]any{"action": "list", "project_path": filepath.Join(repoA, "internal", "api")}); okRes.IsError {
		t.Fatalf("expected same-repo subdir allowed under RestrictToDefaultRepo, got: %s", extractText(okRes))
	}
	escRes := callEngram(t, pinnedSess, map[string]any{"action": "list", "project_path": repoClone})
	if !escRes.IsError || !strings.Contains(extractText(escRes), "escapes pinned repository") {
		t.Fatalf("expected cross-repo escape rejection under RestrictToDefaultRepo, got err=%v text=%s", escRes.IsError, extractText(escRes))
	}
	_ = ctx
}

// 2. [P2 #7-15] parseFlexibleTime endOfDay for YYYY-MM-DD in recall(as_of) and timeline(since/until).
func TestHardeningMCPDateOnlyEndOfDay(t *testing.T) {
	repo := initRepo(t)
	sess := connectMCP(t, Config{DefaultWorkDir: repo})

	res := callEngram(t, sess, map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "Today date boundary invariant", "paths": []string{"internal/api/**"},
	})
	if res.IsError {
		t.Fatalf("record failed: %s", extractText(res))
	}

	today := time.Now().UTC().Format("2006-01-02")

	// recall with date-only as_of=today MUST include records created earlier today!
	recRes := callEngram(t, sess, map[string]any{
		"action": "recall", "paths": []string{"internal/api/handler.go"}, "as_of": today,
	})
	if recRes.IsError || !strings.Contains(extractText(recRes), "Today date boundary invariant") {
		t.Fatalf("expected recall as_of=%s to include today's record, got err=%v text=%s", today, recRes.IsError, extractText(recRes))
	}

	// timeline with date-only since=today, until=today MUST include today's record!
	tlRes := callEngram(t, sess, map[string]any{
		"action": "timeline", "since": today, "until": today,
	})
	if tlRes.IsError || !strings.Contains(extractText(tlRes), "Today date boundary invariant") {
		t.Fatalf("expected timeline since=%s until=%s to include today's record, got err=%v text=%s", today, today, tlRes.IsError, extractText(tlRes))
	}
}

// 3. [P2 #7-16] MCP Resources return ResourceNotFoundError on non-Git dirs and include "unknown" in engram://status.
func TestHardeningMCPResourcesNotFoundAndUnknownCount(t *testing.T) {
	ctx := context.Background()

	// Non-git directory -> all 3 resources must return ResourceNotFound (not -32603 leaking host paths).
	nonGitDir := t.TempDir()
	nonGitSess := connectMCP(t, Config{DefaultWorkDir: nonGitDir})
	for _, uri := range []string{"engram://prime", "engram://status", "engram://audit"} {
		_, err := nonGitSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err == nil {
			t.Fatalf("expected ReadResource(%s) in non-git dir to fail", uri)
		}
		if strings.Contains(err.Error(), nonGitDir) {
			t.Fatalf("ReadResource(%s) leaked host path %q in error: %v", uri, nonGitDir, err)
		}
	}

	// Unborn repo with 2 active records -> engram://status must include "unknown": 2!
	unbornDir := filepath.Join(t.TempDir(), "unborn-mcp")
	if err := os.MkdirAll(unbornDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", unbornDir, "init", "-b", "main")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}
	unbornSess := connectMCP(t, Config{DefaultWorkDir: unbornDir})
	for _, sum := range []string{"Unborn memory 1", "Unborn memory 2"} {
		r := callEngram(t, unbornSess, map[string]any{
			"action": "record", "kind": "decision", "summary": sum, "paths": []string{"main.go"},
		})
		if r.IsError {
			t.Fatalf("record on unborn failed: %s", extractText(r))
		}
	}
	rr, err := unbornSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "engram://status"})
	if err != nil || len(rr.Contents) != 1 {
		t.Fatalf("ReadResource(engram://status) failed: rr=%+v err=%v", rr, err)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal([]byte(rr.Contents[0].Text), &statusPayload); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, rr.Contents[0].Text)
	}
	if statusPayload["active"] != float64(2) || statusPayload["unknown"] != float64(2) {
		t.Fatalf("expected active=2 and unknown=2 in engram://status, got %+v", statusPayload)
	}
}

func initGitRepoAt(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "internal", "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "internal", "api", "handler.go"), []byte("package api\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "chore: init")
	return dir
}

// 5. [WP2 probe 5] Multi-repo allow-list + RequireProjectPath never falls back to os.Getwd(),
// rejects out-of-root repos and forged in-root .git gitdir escapes, and isolates allowed repos.
func TestHardeningMCPAllowedRootsAndNoGetwdFallback(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	repoA := initGitRepoAt(t, filepath.Join(workspace, "repoA"))
	repoB := initGitRepoAt(t, filepath.Join(workspace, "repoB"))
	outside := initGitRepoAt(t, filepath.Join(t.TempDir(), "outsideRepo"))

	// Seed repoA so an implicit os.Getwd() fallback would be observable.
	legacySess := connectMCP(t, Config{DefaultWorkDir: repoA})
	if r := callEngram(t, legacySess, map[string]any{
		"action": "record", "kind": "invariant", "summary": "REPO_A_SENTINEL", "paths": []string{"internal/api/**"},
	}); r.IsError {
		t.Fatalf("seed repoA failed: %s", extractText(r))
	}

	addWorktree := func(repo, path, branch string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("git", "-C", repo, "worktree", "add", path, "-b", branch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git worktree add %s: %v\n%s", path, err, string(out))
		}
	}
	// Allowed worktree lives inside the allow-list (real /root/workspace/.wt topology).
	wtB := filepath.Join(workspace, ".wt", "repoB", "feat-wt")
	addWorktree(repoB, wtB, "feat-wt")
	// Same repo, but the worktree path itself escapes the allow-list.
	wtOutside := filepath.Join(t.TempDir(), "wt-repoB-outside")
	addWorktree(repoB, wtOutside, "feat-wt-outside")

	// Forged .git file inside the allow-list pointing at an outside gitdir.
	forged := filepath.Join(workspace, "forged")
	if err := os.MkdirAll(forged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(forged, ".git"), []byte("gitdir: "+filepath.Join(outside, ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// The MCP hub process cwd is repoA: an implicit fallback would open repoA.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	sess := connectMCP(t, Config{AllowedRoots: []string{workspace}, RequireProjectPath: true, DefaultWorkDir: ""})

	// Empty project_path MUST be rejected and MUST NOT fall back to os.Getwd()==repoA.
	emptyRes := callEngram(t, sess, map[string]any{"action": "list"})
	if !emptyRes.IsError || !strings.Contains(extractText(emptyRes), "project_path is required") {
		t.Fatalf("expected project_path requirement error, got err=%v text=%s", emptyRes.IsError, extractText(emptyRes))
	}
	if strings.Contains(extractText(emptyRes), "REPO_A_SENTINEL") {
		t.Fatalf("empty project_path leaked repoA via os.Getwd() fallback: %s", extractText(emptyRes))
	}

	// Resources must not silently open the hub cwd either (no host path leak).
	rr, resErr := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "engram://status"})
	if resErr == nil {
		t.Fatalf("expected engram://status to be ResourceNotFound without project_path, got %+v", rr)
	}
	if !strings.Contains(strings.ToLower(resErr.Error()), "not found") || strings.Contains(resErr.Error(), repoA) {
		t.Fatalf("expected ResourceNotFound without host path leak, got %v", resErr)
	}

	// Out-of-root repo, in-root forged gitdir escape, and out-of-root worktree are all rejected.
	for name, target := range map[string]string{
		"outside-repo":     outside,
		"forged-gitdir":    forged,
		"outside-worktree": wtOutside,
	} {
		res := callEngram(t, sess, map[string]any{"action": "list", "project_path": target})
		if !res.IsError || !strings.Contains(extractText(res), "escapes configured allowed roots") {
			t.Fatalf("%s must be rejected by allowed roots, got err=%v text=%s", name, res.IsError, extractText(res))
		}
	}

	// Allowed repoB and its in-root worktree share one store and stay isolated from repoA.
	recB := callEngram(t, sess, map[string]any{
		"action": "record", "project_path": repoB, "kind": "decision",
		"summary": "REPO_B_ALLOWED", "paths": []string{"internal/api/**"},
	})
	if recB.IsError {
		t.Fatalf("record in allowed repoB failed: %s", extractText(recB))
	}
	wtList := callEngram(t, sess, map[string]any{"action": "list", "project_path": wtB})
	if wtList.IsError || !strings.Contains(extractText(wtList), "REPO_B_ALLOWED") {
		t.Fatalf("expected repoB worktree to share CommonDir store, got err=%v text=%s", wtList.IsError, extractText(wtList))
	}
	if strings.Contains(extractText(wtList), "REPO_A_SENTINEL") {
		t.Fatalf("repoB worktree leaked repoA records: %s", extractText(wtList))
	}
	listA := callEngram(t, sess, map[string]any{"action": "list", "project_path": repoA})
	if listA.IsError || !strings.Contains(extractText(listA), "REPO_A_SENTINEL") || strings.Contains(extractText(listA), "REPO_B_ALLOWED") {
		t.Fatalf("repoA must stay isolated from repoB, got err=%v text=%s", listA.IsError, extractText(listA))
	}

	// An allow-list without any pinned default repo also forbids the os.Getwd() fallback.
	rootsOnly := connectMCP(t, Config{AllowedRoots: []string{workspace}, DefaultWorkDir: ""})
	if r := callEngram(t, rootsOnly, map[string]any{"action": "list"}); !r.IsError || !strings.Contains(extractText(r), "project_path is required") {
		t.Fatalf("allowed-roots without default repo must forbid implicit project_path, got err=%v text=%s", r.IsError, extractText(r))
	}
}

// 7. [WP2 probes A/B + sibling prefix + multi-root] AllowedRoots also confines the default
// repository (omitted project_path) and every MCP resource, "/a/bc" never matches root "/a/b",
// and the second of several allowed roots is honoured.
func TestHardeningMCPAllowedRootsConfineDefaultRepoAndResources(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	outside := initGitRepoAt(t, filepath.Join(t.TempDir(), "outsideRepo"))
	outsideDBDir := filepath.Join(outside, ".git", "engram")

	// Seed the outside repository with a sentinel that must never leak through the sandbox.
	seedSess := connectMCP(t, Config{DefaultWorkDir: outside})
	if r := callEngram(t, seedSess, map[string]any{
		"action": "record", "kind": "invariant", "summary": "SECRET_OUTSIDE", "paths": []string{"internal/api/**"},
	}); r.IsError {
		t.Fatalf("seed outside repo failed: %s", extractText(r))
	}

	// A linked worktree inside the allow-list whose Git CommonDir lives outside it.
	wtOutsideCommon := filepath.Join(workspace, ".wt", "outsideRepo", "feat")
	if err := os.MkdirAll(filepath.Dir(wtOutsideCommon), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", outside, "worktree", "add", wtOutsideCommon, "-b", "feat-wt").CombinedOutput(); err != nil {
		t.Fatalf("git worktree add: %v\n%s", err, string(out))
	}

	noLeak := func(label, text string) {
		t.Helper()
		for _, secret := range []string{"SECRET_OUTSIDE", outsideDBDir} {
			if strings.Contains(text, secret) {
				t.Fatalf("%s leaked %q: %s", label, secret, text)
			}
		}
	}

	// Probe A: AllowedRoots + an out-of-root DefaultWorkDir. Resources and omitted
	// project_path calls must be refused instead of serving the outside store.
	strictSess := connectMCP(t, Config{DefaultWorkDir: outside, AllowedRoots: []string{workspace}, RequireProjectPath: true})
	for _, uri := range []string{"engram://prime", "engram://status"} {
		rr, err := strictSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err == nil {
			t.Fatalf("ReadResource(%s) must be refused for an out-of-root default repo, got %+v", uri, rr)
		}
		noLeak("ReadResource("+uri+")", err.Error())
	}
	if r := callEngram(t, strictSess, map[string]any{"action": "list"}); !r.IsError || !strings.Contains(extractText(r), "project_path is required") {
		t.Fatalf("expected project_path requirement error, got err=%v text=%s", r.IsError, extractText(r))
	}

	// Same topology without --require-project-path: the default repository itself must be
	// validated against AllowedRoots instead of being served blindly.
	defaultSess := connectMCP(t, Config{DefaultWorkDir: outside, AllowedRoots: []string{workspace}})
	defaultRes := callEngram(t, defaultSess, map[string]any{"action": "list"})
	if !defaultRes.IsError || !strings.Contains(extractText(defaultRes), "escapes configured allowed roots") {
		t.Fatalf("default repository outside allowed roots must be rejected, got err=%v text=%s", defaultRes.IsError, extractText(defaultRes))
	}
	noLeak("default repo list", extractText(defaultRes))

	// Probe B: an in-root worktree whose Git CommonDir escapes the allow-list.
	wtSess := connectMCP(t, Config{DefaultWorkDir: wtOutsideCommon, AllowedRoots: []string{workspace}, RequireProjectPath: true})
	wtList := callEngram(t, wtSess, map[string]any{"action": "list", "project_path": wtOutsideCommon})
	if !wtList.IsError || !strings.Contains(extractText(wtList), "escapes configured allowed roots") {
		t.Fatalf("out-of-root worktree CommonDir must be rejected, got err=%v text=%s", wtList.IsError, extractText(wtList))
	}
	if rr, err := wtSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "engram://status"}); err == nil {
		t.Fatalf("engram://status must be refused for an out-of-root CommonDir, got %+v", rr)
	} else {
		noLeak("ReadResource(engram://status)", err.Error())
	}

	// Sibling prefix: "/a/b-evil" must never match root "/a/b"; the second of several
	// allowed roots must be honoured.
	sibling := initGitRepoAt(t, filepath.Join(filepath.Dir(workspace), filepath.Base(workspace)+"-evil"))
	secondRoot := t.TempDir()
	repoInSecond := initGitRepoAt(t, filepath.Join(secondRoot, "repoC"))

	rootsSess := connectMCP(t, Config{AllowedRoots: []string{workspace, secondRoot}, RequireProjectPath: true})
	siblingRes := callEngram(t, rootsSess, map[string]any{"action": "list", "project_path": sibling})
	if !siblingRes.IsError || !strings.Contains(extractText(siblingRes), "escapes configured allowed roots") {
		t.Fatalf("sibling-prefix repo must not match an allowed root, got err=%v text=%s", siblingRes.IsError, extractText(siblingRes))
	}
	if r := callEngram(t, rootsSess, map[string]any{"action": "list", "project_path": repoInSecond}); r.IsError {
		t.Fatalf("second allowed root must be honoured, got: %s", extractText(r))
	}
}

// 8. [WP2 probe oracle-2] A symlinked <commonDir>/engram directory must never be followed: the
// call is refused, nothing outside leaks, and the outside store keeps its bytes and permissions.
func TestHardeningMCPAllowedRootsRejectsSymlinkedEngramStore(t *testing.T) {
	workspace := t.TempDir()
	outside := initGitRepoAt(t, filepath.Join(t.TempDir(), "outsideSrc"))
	seedSess := connectMCP(t, Config{DefaultWorkDir: outside})
	if r := callEngram(t, seedSess, map[string]any{
		"action": "record", "kind": "invariant", "summary": "SECRET_OUTSIDE", "paths": []string{"internal/api/**"},
	}); r.IsError {
		t.Fatalf("seed outside repo failed: %s", extractText(r))
	}

	clone := filepath.Join(workspace, "clone")
	if out, err := exec.Command("git", "clone", outside, clone).CombinedOutput(); err != nil {
		t.Fatalf("git clone: %v\n%s", err, string(out))
	}
	outsideEngram := filepath.Join(outside, ".git", "engram")
	cloneEngram := filepath.Join(clone, ".git", "engram")
	if err := os.RemoveAll(cloneEngram); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideEngram, cloneEngram); err != nil {
		t.Fatal(err)
	}

	// Loosen the outside store modes so any chmod through the symlink is observable.
	dbPath := filepath.Join(outsideEngram, "engram.db")
	if err := os.Chmod(outsideEngram, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	beforeBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries, err := os.ReadDir(outsideEngram)
	if err != nil {
		t.Fatal(err)
	}

	sess := connectMCP(t, Config{AllowedRoots: []string{workspace}, RequireProjectPath: true, DefaultWorkDir: ""})
	res := callEngram(t, sess, map[string]any{"action": "list", "project_path": clone})
	if !res.IsError || !strings.Contains(extractText(res), "escapes configured allowed roots") {
		t.Fatalf("symlinked engram store must be rejected, got err=%v text=%s", res.IsError, extractText(res))
	}
	if strings.Contains(extractText(res), "SECRET_OUTSIDE") {
		t.Fatalf("symlinked store leaked outside records: %s", extractText(res))
	}

	// Second layer: the store itself refuses a symlinked engram directory, so non-MCP callers
	// (CLI, doctor) cannot chmod/open through the link either.
	if _, err := store.OpenWithOptions(filepath.Join(cloneEngram, "engram.db"), store.OpenOptions{ManagedDir: true}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("store must reject a symlinked engram directory, got err=%v", err)
	}

	afterBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(beforeBytes) {
		t.Fatalf("outside store bytes changed: %d -> %d bytes", len(beforeBytes), len(afterBytes))
	}
	afterEntries, err := os.ReadDir(outsideEngram)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("outside store directory entries changed: %d -> %d", len(beforeEntries), len(afterEntries))
	}
	dirInfo, err := os.Stat(outsideEngram)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("outside store dir permissions mutated to %v", dirInfo.Mode().Perm())
	}
	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if dbInfo.Mode().Perm() != 0o644 {
		t.Fatalf("outside db permissions mutated to %v", dbInfo.Mode().Perm())
	}
}

// 9. [WP2 probe oracle-symlink-root] AllowedRoots are pinned to their real directory at server
// startup, so re-pointing a root symlink while the server runs cannot widen the sandbox.
func TestHardeningMCPAllowedRootsPinsRootSymlinkAtStartup(t *testing.T) {
	parent := t.TempDir()
	realAllow := filepath.Join(parent, "realAllow")
	repoA := initGitRepoAt(t, filepath.Join(realAllow, "repoA"))
	otherRepo := initGitRepoAt(t, filepath.Join(parent, "otherRepo"))
	rootLink := filepath.Join(parent, "allowed-root")
	if err := os.Symlink(realAllow, rootLink); err != nil {
		t.Fatal(err)
	}

	sess := connectMCP(t, Config{AllowedRoots: []string{rootLink}, RequireProjectPath: true})
	if r := callEngram(t, sess, map[string]any{"action": "list", "project_path": repoA}); r.IsError {
		t.Fatalf("in-root repo must be allowed, got: %s", extractText(r))
	}

	// Re-point the root symlink at the parent directory that also holds otherRepo.
	if err := os.Remove(rootLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, rootLink); err != nil {
		t.Fatal(err)
	}
	res := callEngram(t, sess, map[string]any{"action": "list", "project_path": otherRepo})
	if !res.IsError || !strings.Contains(extractText(res), "escapes configured allowed roots") {
		t.Fatalf("re-pointed root symlink must not widen the sandbox, got err=%v text=%s", res.IsError, extractText(res))
	}
}

// 6. [WP2 probe 4 fail-closed] RestrictToDefaultRepo with an invalid pinned repo refuses every call.
func TestHardeningMCPRestrictToDefaultRepoRejectsInvalidPin(t *testing.T) {
	repo := initRepo(t)
	nonGit := t.TempDir()
	sess := connectMCP(t, Config{DefaultWorkDir: nonGit, RestrictToDefaultRepo: true})

	res := callEngram(t, sess, map[string]any{"action": "list", "project_path": repo})
	if !res.IsError || !strings.Contains(extractText(res), "pinned default repository is not a valid git repository") {
		t.Fatalf("expected fail-closed pin error, got err=%v text=%s", res.IsError, extractText(res))
	}
	if res := callEngram(t, sess, map[string]any{"action": "list"}); !res.IsError {
		t.Fatalf("expected empty project_path on an invalid pin to fail, got %s", extractText(res))
	}
}

// 4. [P2 #7-17 & #7-19 & Doctor read-only] Enum normalization/validation, argUnwrapMiddleware safety, and read-only MCP doctor.
func TestHardeningMCPEnumsMiddlewareAndReadOnlyDoctor(t *testing.T) {
	ctx := context.Background()
	repo := initRepo(t)
	sess := connectMCP(t, Config{DefaultWorkDir: repo})

	// Uppercase kind normalization in record, recall, list, timeline, and uppercase relation in link.
	r1 := callEngram(t, sess, map[string]any{
		"action": "record", "kind": "INVARIANT",
		"summary": "Uppercase kind invariant", "paths": []string{"internal/api/**"},
	})
	if r1.IsError {
		t.Fatalf("expected uppercase INVARIANT kind to normalize, got: %s", extractText(r1))
	}
	id1 := extractMemID(extractText(r1))

	r2 := callEngram(t, sess, map[string]any{
		"action": "record", "kind": "Decision",
		"summary": "Mixed-case kind decision", "paths": []string{"internal/api/**"},
	})
	if r2.IsError {
		t.Fatalf("expected mixed-case Decision kind to normalize, got: %s", extractText(r2))
	}
	id2 := extractMemID(extractText(r2))

	if linkRes := callEngram(t, sess, map[string]any{
		"action": "link", "from_id": id2, "relation": "RELATES_TO", "to_id": id1,
	}); linkRes.IsError {
		t.Fatalf("expected uppercase RELATES_TO relation to normalize, got: %s", extractText(linkRes))
	}

	if recRes := callEngram(t, sess, map[string]any{
		"action": "recall", "kind": "INVARIANT", "paths": []string{"internal/api/handler.go"},
	}); recRes.IsError || !strings.Contains(extractText(recRes), "Uppercase kind invariant") {
		t.Fatalf("expected uppercase kind in recall to match, got err=%v text=%s", recRes.IsError, extractText(recRes))
	}

	if listAll := callEngram(t, sess, map[string]any{"action": "list", "status": " ALL "}); listAll.IsError || !strings.Contains(extractText(listAll), id1) {
		t.Fatalf("expected list status=' ALL ' to succeed, got err=%v text=%s", listAll.IsError, extractText(listAll))
	}

	// Invalid enum values MUST return IsError=true (never silently return 0 records).
	invalidCalls := []map[string]any{
		{"action": "recall", "kind": "bogus"},
		{"action": "timeline", "kind": "bogus"},
		{"action": "list", "kind": "bogus"},
		{"action": "list", "status": "deleted"},
		{"action": "link", "from_id": id2, "relation": "bogus", "to_id": id1},
		{"action": "check_diff", "staged": true, "base_ref": "HEAD"},
		{"action": "graph", "id": id1, "depth": 100},
		{"action": "record", "kind": "decision", "summary": "neg conf", "paths": []string{"internal/api/**"}, "confidence": -0.5},
	}
	for _, args := range invalidCalls {
		res := callEngram(t, sess, args)
		if !res.IsError {
			t.Fatalf("expected IsError=true for invalid args %v, got text=%s", args, extractText(res))
		}
	}

	// MCP action=doctor with fix=false must inspect real permissions WITHOUT mutating 0755/0644 -> 0700/0600!
	svc, err := service.Open(ctx, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	dbPath := svc.DBPath()
	dbDir := filepath.Dir(dbPath)
	_ = svc.Close()

	if err := os.Chmod(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	docRes := callEngram(t, sess, map[string]any{"action": "doctor", "fix": false})
	if docRes.IsError || !strings.Contains(extractText(docRes), `"healthy": false`) {
		t.Fatalf("expected MCP doctor(fix=false) to report healthy=false on loose perms, got err=%v text=%s", docRes.IsError, extractText(docRes))
	}
	if fi, err := os.Stat(dbPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("MCP doctor(fix=false) mutated db file permissions to %v", fi.Mode().Perm())
	}

	// argUnwrapMiddleware nil-guard (both nil req and typed-nil *CallToolParamsRaw) & JSON-object-only unwrapping.
	mw := argUnwrapMiddleware(func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		return nil, nil
	})
	if _, err := mw(ctx, "tools/call", nil); err != nil {
		t.Fatalf("argUnwrapMiddleware panicked/errored on nil req: %v", err)
	}
	if _, err := mw(ctx, "tools/call", &mcp.ServerRequest[*mcp.CallToolParamsRaw]{Params: nil}); err != nil {
		t.Fatalf("argUnwrapMiddleware panicked/errored on typed-nil CallToolParamsRaw: %v", err)
	}
	for _, nonObj := range []string{`"null"`, `"123"`, `"[1,2]"`, `"\"null\""`} {
		out, depth := unwrapArgString(json.RawMessage(nonObj))
		if depth != 0 || string(out) != nonObj {
			t.Fatalf("unwrapArgString must NOT unwrap non-object %s, got depth=%d out=%s", nonObj, depth, string(out))
		}
	}
	doubleWrapped := json.RawMessage(`"\"{\\\"action\\\":\\\"audit\\\"}\""`)
	out, depth := unwrapArgString(doubleWrapped)
	if depth != 2 || string(out) != `{"action":"audit"}` {
		t.Fatalf("expected double-wrapped JSON object to unwrap cleanly, got depth=%d out=%s", depth, string(out))
	}
}

// readOnlyStoreDir returns the shared engram store directory of a test repository.
func readOnlyStoreDir(repo string) string {
	return filepath.Join(repo, ".git", "engram")
}

// storeDirEntries returns the comma-joined directory entry names of dir ("" when absent).
func storeDirEntries(t *testing.T, dir string) string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read store dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(list))
	for _, e := range list {
		names = append(names, e.Name())
	}
	return strings.Join(names, ",")
}

// filePerm returns the permission bits of path, or 0 when the path does not exist.
func filePerm(path string) os.FileMode {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Mode().Perm()
}

// storeStateSnapshot captures the observable on-disk state of an engram store so a read-only call
// can be proven to leave every byte, permission, and directory entry untouched.
type storeStateSnapshot struct {
	entries    string
	dirPerm    os.FileMode
	dbPerm     os.FileMode
	dbBytes    string
	repoID     string
	repoIDInfo os.FileInfo
}

func snapshotStoreState(t *testing.T, engramDir string) storeStateSnapshot {
	t.Helper()
	dbPath := filepath.Join(engramDir, "engram.db")
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read database %s: %v", dbPath, err)
	}
	repoIDPath := filepath.Join(engramDir, "repo_id")
	repoID, err := os.ReadFile(repoIDPath)
	if err != nil {
		t.Fatalf("read repo_id %s: %v", repoIDPath, err)
	}
	repoIDInfo, err := os.Stat(repoIDPath)
	if err != nil {
		t.Fatalf("stat repo_id %s: %v", repoIDPath, err)
	}
	return storeStateSnapshot{
		entries:    storeDirEntries(t, engramDir),
		dirPerm:    filePerm(engramDir),
		dbPerm:     filePerm(dbPath),
		dbBytes:    string(dbBytes),
		repoID:     string(repoID),
		repoIDInfo: repoIDInfo,
	}
}

// assertStoreUnchanged fails when any captured byte, permission, inode, or entry moved.
func assertStoreUnchanged(t *testing.T, engramDir string, before storeStateSnapshot) {
	t.Helper()
	after := snapshotStoreState(t, engramDir)
	switch {
	case after.dbBytes != before.dbBytes:
		t.Fatalf("database mutated: %d -> %d bytes", len(before.dbBytes), len(after.dbBytes))
	case after.repoID != before.repoID:
		t.Fatalf("repo_id rewritten: %q -> %q", before.repoID, after.repoID)
	case !os.SameFile(before.repoIDInfo, after.repoIDInfo):
		t.Fatalf("repo_id replaced (temp file + rename) by a read-only call")
	case after.entries != before.entries:
		t.Fatalf("store directory entries changed: %q -> %q", before.entries, after.entries)
	case after.dirPerm != before.dirPerm:
		t.Fatalf("store dir chmodded: %v -> %v", before.dirPerm, after.dirPerm)
	case after.dbPerm != before.dbPerm:
		t.Fatalf("database chmodded: %v -> %v", before.dbPerm, after.dbPerm)
	}
}

// 10. [read-only probe 1] --read-only on an uninitialized repository fails closed and never
// creates <commonDir>/engram, the database, or any WAL/SHM/repo_id entry.
func TestReadOnlyMCPUninitializedRepoCreatesNothing(t *testing.T) {
	repo := initRepo(t)
	engramDir := readOnlyStoreDir(repo)
	if _, err := os.Stat(engramDir); !os.IsNotExist(err) {
		t.Fatalf("fixture precondition: %s must not exist yet (err=%v)", engramDir, err)
	}

	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})
	for _, args := range []map[string]any{
		{"action": "prime"},
		{"action": "recall", "paths": []string{"internal/api/handler.go"}},
		{"action": "list"},
		{"action": "audit"},
		{"action": "consolidate"},
		{"action": "check_diff"},
	} {
		res := callEngram(t, sess, args)
		if !res.IsError || !strings.Contains(extractText(res), "read-only mode") {
			t.Fatalf("%v on an uninitialized repo must be an isError read-only failure, got err=%v text=%s",
				args["action"], res.IsError, extractText(res))
		}
	}
	if _, err := os.Stat(engramDir); !os.IsNotExist(err) {
		t.Fatalf("read-only calls created %s (entries=%s)", engramDir, storeDirEntries(t, engramDir))
	}
}

// 11. [read-only probe 2] --read-only serves an initialized store without backfilling missing
// vectors, migrating repo_id, or chmodding anything on disk.
func TestReadOnlyMCPExistingStoreIsSideEffectFree(t *testing.T) {
	repo := initRepo(t)
	engramDir := readOnlyStoreDir(repo)
	dbPath := filepath.Join(engramDir, "engram.db")

	seed := connectMCP(t, Config{DefaultWorkDir: repo})
	recRes := callEngram(t, seed, map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "READONLY_SEED_INVARIANT", "paths": []string{"internal/api/**"},
	})
	if recRes.IsError {
		t.Fatalf("seed record failed: %s", extractText(recRes))
	}
	id := extractMemID(extractText(recRes))
	if id == "" {
		t.Fatalf("seed record returned no id: %s", extractText(recRes))
	}

	// Drop every vector row so any read path that backfills would write to the store.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM record_vectors`); err != nil {
		t.Fatalf("delete vector rows: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw handle: %v", err)
	}
	if _, err := os.Stat(dbPath + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("fixture precondition: -wal must be checkpointed away, stat err=%v", err)
	}

	// Loosen the store modes so any chmod by the read-only path is observable.
	if err := os.Chmod(engramDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	// Make the diff channel of check_diff non-empty so it runs the full recall path.
	if err := os.WriteFile(filepath.Join(repo, "internal", "api", "handler.go"), []byte("package api\n\nfunc Handle() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	beforeState := snapshotStoreState(t, engramDir)

	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})
	// project_path is passed explicitly so repository resolution (and its repo_id handling) runs too.
	reads := []map[string]any{
		{"action": "recall", "paths": []string{"internal/api/handler.go"}, "project_path": repo},
		{"action": "prime", "project_path": repo},
		{"action": "consolidate", "apply": false, "project_path": repo},
		{"action": "list", "project_path": repo},
		{"action": "get", "id": id, "project_path": repo},
		{"action": "timeline", "anchor_id": id, "project_path": repo},
		{"action": "batch_get", "ids": []string{id}, "project_path": repo},
		{"action": "graph", "id": id, "project_path": repo},
		{"action": "check_diff", "project_path": repo},
		{"action": "audit", "archive_merged_dead_ends": false, "project_path": repo},
		{"action": "doctor", "fix": false, "project_path": repo},
	}
	for _, args := range reads {
		if res := callEngram(t, sess, args); res.IsError {
			t.Fatalf("%v must succeed in read-only mode, got: %s", args["action"], extractText(res))
		}
	}
	recall := callEngram(t, sess, map[string]any{"action": "recall", "paths": []string{"internal/api/handler.go"}})
	if recall.IsError || !strings.Contains(extractText(recall), "READONLY_SEED_INVARIANT") {
		t.Fatalf("read-only recall must return the seeded record, got err=%v text=%s", recall.IsError, extractText(recall))
	}

	assertStoreUnchanged(t, engramDir, beforeState)

	// No vector backfill and no schema drift happened behind the scenes.
	rawAfter, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawAfter.Close()
	var vectors int
	var schemaVersion string
	if err := rawAfter.QueryRow(`SELECT COUNT(*) FROM record_vectors`).Scan(&vectors); err != nil {
		t.Fatalf("count vectors after read-only calls: %v", err)
	}
	if err := rawAfter.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&schemaVersion); err != nil {
		t.Fatalf("read schema_version after read-only calls: %v", err)
	}
	if vectors != 0 || schemaVersion != "3" {
		t.Fatalf("read-only calls backfilled vectors (%d) or drifted schema_meta (%q)", vectors, schemaVersion)
	}

	// A store whose repo_id file is missing must not gain one from a read-only call: a
	// re-persisted repo_id would silently rebind the store on the next writable open.
	repoIDPath := filepath.Join(engramDir, "repo_id")
	if err := os.Remove(repoIDPath); err != nil {
		t.Fatal(err)
	}
	entriesWithoutRepoID := storeDirEntries(t, engramDir)
	for _, args := range []map[string]any{
		{"action": "prime", "project_path": repo},
		{"action": "doctor", "project_path": repo},
	} {
		if res := callEngram(t, sess, args); res.IsError {
			t.Fatalf("%v on a store without repo_id must still read, got: %s", args["action"], extractText(res))
		}
	}
	if _, err := os.Stat(repoIDPath); !os.IsNotExist(err) {
		t.Fatalf("read-only call created %s (stat err=%v)", repoIDPath, err)
	}
	if got := storeDirEntries(t, engramDir); got != entriesWithoutRepoID {
		t.Fatalf("read-only call changed store entries: %q -> %q", entriesWithoutRepoID, got)
	}
}

// 12. [read-only probe 3] Every write action and every mutating flag is refused before any
// repository resolution, leaving an uninitialized repo empty and an initialized store intact.
func TestReadOnlyMCPRejectsWriteActionsAndFlags(t *testing.T) {
	repo := initRepo(t)
	engramDir := readOnlyStoreDir(repo)
	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})

	refused := []map[string]any{
		{"action": "record", "kind": "invariant", "summary": "RO_WRITE_PROBE", "paths": []string{"internal/api/**"}},
		{"action": "link", "from_id": "mem_a", "relation": "relates_to", "to_id": "mem_b"},
		{"action": "verify", "id": "mem_a"},
		{"action": "supersede", "id": "mem_a", "new_id": "mem_b"},
		{"action": "archive", "id": "mem_a"},
		{"action": "sync_push"},
		{"action": "sync_pull"},
		{"action": "audit", "archive_merged_dead_ends": true},
		{"action": "consolidate", "apply": true},
		{"action": "doctor", "fix": true},
		{"action": "delete"},
	}

	// Ordering proof: the gate fires before repository resolution, so an unusable project_path
	// still yields the read-only refusal instead of a path error.
	ordering := callEngram(t, sess, map[string]any{
		"action": "record", "kind": "invariant", "summary": "RO_WRITE_PROBE",
		"paths": []string{"internal/api/**"}, "project_path": "/nonexistent/read-only-probe",
	})
	if !ordering.IsError || !strings.Contains(extractText(ordering), "read-only mode") {
		t.Fatalf("write action must be refused before project_path resolution, got err=%v text=%s",
			ordering.IsError, extractText(ordering))
	}
	for _, args := range refused {
		res := callEngram(t, sess, args)
		if !res.IsError || !strings.Contains(extractText(res), "read-only mode") {
			t.Fatalf("%v must be refused in read-only mode, got err=%v text=%s", args["action"], res.IsError, extractText(res))
		}
	}
	if _, err := os.Stat(engramDir); !os.IsNotExist(err) {
		t.Fatalf("refused write actions created %s (entries=%s)", engramDir, storeDirEntries(t, engramDir))
	}

	// Against an initialized store the same refusals must leave every byte and mode intact.
	seed := connectMCP(t, Config{DefaultWorkDir: repo})
	if res := callEngram(t, seed, map[string]any{
		"action": "record", "kind": "invariant", "summary": "RO_SEED_KEEP", "paths": []string{"internal/api/**"},
	}); res.IsError {
		t.Fatalf("seed record failed: %s", extractText(res))
	}
	beforeState := snapshotStoreState(t, engramDir)

	for _, args := range refused {
		res := callEngram(t, sess, args)
		if !res.IsError || !strings.Contains(extractText(res), "read-only mode") {
			t.Fatalf("%v must be refused on an initialized store, got err=%v text=%s", args["action"], res.IsError, extractText(res))
		}
	}
	assertStoreUnchanged(t, engramDir, beforeState)
}

// 13. [read-only probe 4] A symlinked <commonDir>/engram or engram.db is refused by both
// store.OpenReadOnly and an mcp --read-only session, and the outside target stays untouched.
func TestReadOnlyMCPSymlinkDefense(t *testing.T) {
	outside := initGitRepoAt(t, filepath.Join(t.TempDir(), "outsideRO"))
	seed := connectMCP(t, Config{DefaultWorkDir: outside})
	if res := callEngram(t, seed, map[string]any{
		"action": "record", "kind": "invariant", "summary": "OUTSIDE_RO_SECRET", "paths": []string{"internal/api/**"},
	}); res.IsError {
		t.Fatalf("seed outside repo failed: %s", extractText(res))
	}
	outsideEngram := readOnlyStoreDir(outside)
	outsideDB := filepath.Join(outsideEngram, "engram.db")
	beforeDB, err := os.ReadFile(outsideDB)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries := storeDirEntries(t, outsideEngram)

	// Case A: <commonDir>/engram points at the outside store directory.
	dirClone := initGitRepoAt(t, filepath.Join(t.TempDir(), "dirCloneRO"))
	dirCloneEngram := readOnlyStoreDir(dirClone)
	if err := os.RemoveAll(dirCloneEngram); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideEngram, dirCloneEngram); err != nil {
		t.Fatal(err)
	}
	dirSess := connectMCP(t, Config{DefaultWorkDir: dirClone, ReadOnly: true})
	dirRes := callEngram(t, dirSess, map[string]any{"action": "list"})
	if !dirRes.IsError || !strings.Contains(extractText(dirRes), "symbolic link") {
		t.Fatalf("mcp --read-only must refuse a symlinked engram directory, got err=%v text=%s",
			dirRes.IsError, extractText(dirRes))
	}
	if strings.Contains(extractText(dirRes), "OUTSIDE_RO_SECRET") {
		t.Fatalf("symlinked engram directory leaked outside records: %s", extractText(dirRes))
	}
	if _, err := store.OpenReadOnly(filepath.Join(dirCloneEngram, "engram.db")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("store.OpenReadOnly must refuse a symlinked engram directory, got err=%v", err)
	}

	// Case B: engram.db itself points at the outside database file.
	dbClone := initGitRepoAt(t, filepath.Join(t.TempDir(), "dbCloneRO"))
	dbCloneEngram := readOnlyStoreDir(dbClone)
	if err := os.MkdirAll(dbCloneEngram, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDB, filepath.Join(dbCloneEngram, "engram.db")); err != nil {
		t.Fatal(err)
	}
	dbSess := connectMCP(t, Config{DefaultWorkDir: dbClone, ReadOnly: true})
	dbRes := callEngram(t, dbSess, map[string]any{"action": "list"})
	if !dbRes.IsError || !strings.Contains(extractText(dbRes), "symbolic link") {
		t.Fatalf("mcp --read-only must refuse a symlinked engram.db, got err=%v text=%s",
			dbRes.IsError, extractText(dbRes))
	}
	if strings.Contains(extractText(dbRes), "OUTSIDE_RO_SECRET") {
		t.Fatalf("symlinked engram.db leaked outside records: %s", extractText(dbRes))
	}
	if _, err := store.OpenReadOnly(filepath.Join(dbCloneEngram, "engram.db")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("store.OpenReadOnly must refuse a symlinked engram.db, got err=%v", err)
	}

	afterDB, err := os.ReadFile(outsideDB)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDB) != string(beforeDB) {
		t.Fatalf("outside store bytes changed through a symlink: %d -> %d bytes", len(beforeDB), len(afterDB))
	}
	if got := storeDirEntries(t, outsideEngram); got != beforeEntries {
		t.Fatalf("outside store entries changed through a symlink: %q -> %q", beforeEntries, got)
	}

	// DoctorAt(false) on a symlinked store must report unhealthy and never panic.
	if rep, err := service.DoctorAt(context.Background(), dirClone, "", false); err != nil || rep.Healthy {
		t.Fatalf("DoctorAt on a symlinked engram dir must report Healthy=false, got rep=%+v err=%v", rep, err)
	}
	if rep, err := service.DoctorAt(context.Background(), dbClone, "", false); err != nil || rep.Healthy {
		t.Fatalf("DoctorAt on a symlinked engram.db must report Healthy=false, got rep=%+v err=%v", rep, err)
	}
}

// gitAt runs a git subcommand inside dir with a hermetic identity/config environment.
func gitAt(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// 14. [read-only probe 5] Records written while the repository was unborn must stay visible after
// the first commit through an mcp --read-only session (tool calls + resources) with zero writes.
func TestReadOnlyMCPUnbornFirstCommitVisibility(t *testing.T) {
	ctx := context.Background()
	repo := filepath.Join(t.TempDir(), "unbornMCP")
	if err := os.MkdirAll(filepath.Join(repo, "internal", "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitAt(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "internal", "api", "handler.go"), []byte("package api\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Unborn repository: the record is stored under the FallbackRepoID and no repo_id is written.
	rwSvc, err := service.Open(ctx, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := rwSvc.Record(ctx, service.RecordInput{
		Kind:      "invariant",
		Summary:   "UNBORN_MCP_INVARIANT",
		PathGlobs: []string{"internal/api/handler.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rwSvc.Close(); err != nil {
		t.Fatal(err)
	}

	// First commit switches RepoID to the root-commit seed; the store must stay untouched.
	gitAt(t, repo, "add", "-A")
	gitAt(t, repo, "commit", "-m", "chore: first commit")

	engramDir := readOnlyStoreDir(repo)
	dbPath := filepath.Join(engramDir, "engram.db")
	repoIDPath := filepath.Join(engramDir, "repo_id")
	if _, err := os.Stat(repoIDPath); !os.IsNotExist(err) {
		t.Fatalf("fixture precondition: repo_id must not exist yet (err=%v)", err)
	}
	beforeDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries := storeDirEntries(t, engramDir)

	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})

	listRes := callEngram(t, sess, map[string]any{"action": "list"})
	if listRes.IsError || !strings.Contains(extractText(listRes), "UNBORN_MCP_INVARIANT") {
		t.Fatalf("read-only list must return the pre-commit record, got err=%v text=%s", listRes.IsError, extractText(listRes))
	}
	getRes := callEngram(t, sess, map[string]any{"action": "get", "id": rec.Record.ID})
	if getRes.IsError || !strings.Contains(extractText(getRes), "UNBORN_MCP_INVARIANT") {
		t.Fatalf("read-only get must return the pre-commit record, got err=%v text=%s", getRes.IsError, extractText(getRes))
	}
	recallRes := callEngram(t, sess, map[string]any{"action": "recall", "paths": []string{"internal/api/handler.go"}})
	if recallRes.IsError || !strings.Contains(extractText(recallRes), "UNBORN_MCP_INVARIANT") {
		t.Fatalf("read-only recall must return the pre-commit record, got err=%v text=%s", recallRes.IsError, extractText(recallRes))
	}
	primeRes := callEngram(t, sess, map[string]any{"action": "prime"})
	if primeRes.IsError || !strings.Contains(extractText(primeRes), "UNBORN_MCP_INVARIANT") {
		t.Fatalf("read-only prime must surface the pre-commit record, got err=%v text=%s", primeRes.IsError, extractText(primeRes))
	}

	// MCP resources use the same read-only handle and must see the pre-commit record too.
	res, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "engram://prime"})
	if err != nil || len(res.Contents) == 0 || !strings.Contains(res.Contents[0].Text, "UNBORN_MCP_INVARIANT") {
		t.Fatalf("engram://prime resource must see the pre-commit record, got res=%+v err=%v", res, err)
	}

	afterDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDB) != string(beforeDB) {
		t.Fatalf("read-only MCP calls mutated the database: %d -> %d bytes", len(beforeDB), len(afterDB))
	}
	if got := storeDirEntries(t, engramDir); got != beforeEntries {
		t.Fatalf("read-only MCP calls changed store entries: %q -> %q", beforeEntries, got)
	}
	if _, err := os.Stat(repoIDPath); !os.IsNotExist(err) {
		t.Fatalf("read-only MCP calls created %s (stat err=%v)", repoIDPath, err)
	}
}

// 15. [read-only probe 6] A live writer holding committed frames in -wal must be visible to both
// service.OpenReadOnly and an mcp --read-only session (no immutable=1 stale snapshot), and the
// read-only path must create no extra directory entries.
func TestReadOnlySeesLiveWALFrames(t *testing.T) {
	ctx := context.Background()
	repo := initRepo(t)

	// Keep the writable connection open so -wal holds un-checkpointed committed frames.
	rwSvc, err := service.Open(ctx, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rwSvc.Close() }()
	rec, err := rwSvc.Record(ctx, service.RecordInput{
		Kind:      "invariant",
		Summary:   "LIVE_WAL_FRAME_INVARIANT",
		PathGlobs: []string{"internal/api/handler.go"},
	})
	if err != nil {
		t.Fatal(err)
	}

	engramDir := readOnlyStoreDir(repo)
	dbPath := filepath.Join(engramDir, "engram.db")
	walInfo, err := os.Stat(dbPath + "-wal")
	if err != nil || walInfo.Size() == 0 {
		t.Fatalf("fixture precondition: a non-empty -wal is required, err=%v", err)
	}
	if _, err := os.Stat(dbPath + "-shm"); err != nil {
		t.Fatalf("fixture precondition: an active -shm is required, err=%v", err)
	}
	entriesBefore := storeDirEntries(t, engramDir)

	roSvc, err := service.OpenReadOnly(ctx, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := roSvc.Get(ctx, rec.Record.ID)
	if err != nil || got.Summary != "LIVE_WAL_FRAME_INVARIANT" {
		t.Fatalf("OpenReadOnly must read the WAL-committed record, got %+v err=%v", got, err)
	}
	if err := roSvc.Close(); err != nil {
		t.Fatal(err)
	}

	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})
	listRes := callEngram(t, sess, map[string]any{"action": "list"})
	if listRes.IsError || !strings.Contains(extractText(listRes), "LIVE_WAL_FRAME_INVARIANT") {
		t.Fatalf("mcp --read-only list must read the WAL-committed record, got err=%v text=%s", listRes.IsError, extractText(listRes))
	}
	recallRes := callEngram(t, sess, map[string]any{"action": "recall", "paths": []string{"internal/api/handler.go"}})
	if recallRes.IsError || !strings.Contains(extractText(recallRes), "LIVE_WAL_FRAME_INVARIANT") {
		t.Fatalf("mcp --read-only recall must read the WAL-committed record, got err=%v text=%s", recallRes.IsError, extractText(recallRes))
	}

	if got := storeDirEntries(t, engramDir); got != entriesBefore {
		t.Fatalf("read-only access created extra store entries: %q -> %q", entriesBefore, got)
	}
}

// 16. [read-only probe 7] A read-only server must advertise its role: Instructions and the tool
// Description declare read-only mode, list only allowed actions, and never instruct record calls.
func TestReadOnlyMCPInstructionsAndToolDescription(t *testing.T) {
	repo := initRepo(t)
	sess := connectMCP(t, Config{DefaultWorkDir: repo, ReadOnly: true})

	initRes := sess.InitializeResult()
	if initRes == nil || initRes.Instructions == "" {
		t.Fatalf("read-only server must send Instructions, got %+v", initRes)
	}
	instructions := initRes.Instructions
	if !strings.Contains(instructions, "READ-ONLY") {
		t.Fatalf("read-only Instructions must declare READ-ONLY mode, got:\n%s", instructions)
	}
	if strings.Contains(instructions, "record") || strings.Contains(instructions, "supersede") {
		t.Fatalf("read-only Instructions must not instruct calling record/supersede, got:\n%s", instructions)
	}
	for _, allowed := range []string{"prime", "recall", "timeline", "batch_get", "graph", "check_diff", "list", "get", "audit", "consolidate", "doctor"} {
		if !strings.Contains(instructions, allowed) {
			t.Fatalf("read-only Instructions must list allowed action %q, got:\n%s", allowed, instructions)
		}
	}
	for _, flag := range []string{"archive_merged_dead_ends", "apply", "fix"} {
		if !strings.Contains(instructions, flag) {
			t.Fatalf("read-only Instructions must name rejected write flag %q, got:\n%s", flag, instructions)
		}
	}

	toolsRes, err := sess.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil || len(toolsRes.Tools) != 1 {
		t.Fatalf("expected exactly 1 tool, got %+v err=%v", toolsRes, err)
	}
	desc := toolsRes.Tools[0].Description
	if !strings.Contains(desc, "READ-ONLY") {
		t.Fatalf("read-only tool Description must declare READ-ONLY mode, got:\n%s", desc)
	}
	if strings.Contains(desc, "record") || strings.Contains(desc, "supersede") || strings.Contains(desc, "sync_push") {
		t.Fatalf("read-only tool Description must not advertise write actions, got:\n%s", desc)
	}
	for _, allowed := range []string{"prime", "recall", "timeline", "batch_get", "graph", "check_diff", "list", "get", "audit", "consolidate", "doctor"} {
		if !strings.Contains(desc, allowed) {
			t.Fatalf("read-only tool Description must list allowed action %q, got:\n%s", allowed, desc)
		}
	}
	for _, flag := range []string{"archive_merged_dead_ends", "apply", "fix"} {
		if !strings.Contains(desc, flag) {
			t.Fatalf("read-only tool Description must name rejected write flag %q, got:\n%s", flag, desc)
		}
	}

	// The Args schema must stay untouched: read-only is a policy gate, not a schema change.
	schema, ok := toolsRes.Tools[0].InputSchema.(map[string]any)
	if !ok {
		t.Fatalf("unexpected input schema type %T", toolsRes.Tools[0].InputSchema)
	}
	required, _ := schema["required"].([]any)
	if len(required) == 0 || required[0] != "action" {
		t.Fatalf("engram tool schema must keep action as a required field, got %+v", schema)
	}

	promptsRes, err := sess.ListPrompts(context.Background(), &mcp.ListPromptsParams{})
	if err != nil {
		t.Fatalf("ListPrompts failed: %v", err)
	}
	promptNames := make(map[string]bool, len(promptsRes.Prompts))
	for _, p := range promptsRes.Prompts {
		promptNames[p.Name] = true
	}
	if !promptNames["review-diff"] || promptNames["capture-learning"] {
		t.Fatalf("read-only server must expose only review-diff, got prompts %+v", promptsRes.Prompts)
	}

	emptyActionRes := callEngram(t, sess, map[string]any{"action": "  "})
	if !emptyActionRes.IsError {
		t.Fatalf("read-only empty action must error, got: %s", extractText(emptyActionRes))
	}
	emptyActionErr := extractText(emptyActionRes)
	for _, allowed := range []string{"prime", "recall", "timeline", "batch_get", "graph", "check_diff", "list", "get", "audit", "consolidate", "doctor"} {
		if !strings.Contains(emptyActionErr, allowed) {
			t.Fatalf("read-only empty action error must list allowed action %q, got: %s", allowed, emptyActionErr)
		}
	}
	for _, forbidden := range []string{"record", "supersede", "sync_push"} {
		if strings.Contains(emptyActionErr, forbidden) {
			t.Fatalf("read-only empty action error must not list write action %q, got: %s", forbidden, emptyActionErr)
		}
	}
}
