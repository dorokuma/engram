package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCompiledBinaryStdioMCP(t *testing.T) {
	ctx := context.Background()
	repo := setupCLIRepo(t)

	binPath := filepath.Join(t.TempDir(), "engram-test-bin")
	build := exec.CommandContext(ctx, "go", "build", "-o", binPath, "../../cmd/engram")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build binary failed: %v\n%s", err, string(out))
	}

	transport := &mcp.CommandTransport{
		Command: exec.CommandContext(ctx, binPath, "mcp", "--repo", repo),
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-stdio-client", Version: "0.1"}, nil)
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio MCP connect failed: %v", err)
	}
	defer sess.Close()

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "engram",
		Arguments: map[string]any{
			"action":  "record",
			"kind":    "invariant",
			"summary": "Real stdio binary persists to shared git-common-dir WAL",
			"paths":   []string{"core/engine.go"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("stdio record failed: err=%v res=%+v", err, res)
	}

	recRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "engram",
		Arguments: map[string]any{
			"action": "recall",
			"paths":  []string{"core/engine.go"},
		},
	})
	if err != nil || recRes.IsError {
		t.Fatalf("stdio recall failed: err=%v res=%+v", err, recRes)
	}
	var text string
	for _, c := range recRes.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	if !strings.Contains(text, "shared git-common-dir WAL") {
		t.Fatalf("expected stdio recalled text, got:\n%s", text)
	}
}

func gitAt(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=CLI Test",
		"GIT_AUTHOR_EMAIL=cli@example.com",
		"GIT_COMMITTER_NAME=CLI Test",
		"GIT_COMMITTER_EMAIL=cli@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func initCLIRepoAt(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitAt(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "core", "engine.go"), []byte("package core\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitAt(t, dir, "add", "-A")
	gitAt(t, dir, "commit", "-m", "chore: initial core\n\nEngram-Invariant: Engine state transitions must be idempotent")
	return dir
}

func buildEngramTestBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "engram-test-bin")
	if out, err := exec.Command("go", "build", "-o", binPath, "../../cmd/engram").CombinedOutput(); err != nil {
		t.Fatalf("build binary failed: %v\n%s", err, string(out))
	}
	return binPath
}

// runEngramBinary runs the compiled CLI once and returns its exit code and combined output.
func runEngramBinary(t *testing.T, binPath string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, args...).CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("run engram %v: %v\n%s", args, err, string(out))
	}
	return ee.ExitCode(), string(out)
}

// 4. [WP2 probe 4] Single-repo pinning over a real stdio subprocess: same-repo subdir and
// linked worktree are allowed, other repos and same-root clones are rejected, and a missing or
// non-Git --repo fails closed with exit 2.
func TestCompiledBinaryMCPRestrictToDefaultRepoConfinement(t *testing.T) {
	ctx := context.Background()
	binPath := buildEngramTestBinary(t)
	workspace := t.TempDir()
	repoA := initCLIRepoAt(t, filepath.Join(workspace, "repoA"))
	repoB := initCLIRepoAt(t, filepath.Join(workspace, "repoB"))

	// Same root commit (identical RepoID) but a different Git CommonDir.
	repoClone := filepath.Join(workspace, "cloneA")
	if out, err := exec.Command("git", "clone", repoA, repoClone).CombinedOutput(); err != nil {
		t.Fatalf("git clone: %v\n%s", err, string(out))
	}
	wtA := filepath.Join(workspace, ".wt", "repoA", "feat")
	if err := os.MkdirAll(filepath.Dir(wtA), 0o755); err != nil {
		t.Fatal(err)
	}
	gitAt(t, repoA, "worktree", "add", wtA, "-b", "feat-wt")

	transport := &mcp.CommandTransport{Command: exec.CommandContext(ctx, binPath, "mcp", "--repo", repoA, "--restrict-to-default-repo")}
	client := mcp.NewClient(&mcp.Implementation{Name: "wp2-pinned-client", Version: "0.1"}, nil)
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio MCP connect failed: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "engram", Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%v) transport error: %v", args["action"], err)
		}
		return res
	}
	text := func(res *mcp.CallToolResult) string {
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return b.String()
	}

	// Same-repo subdirectory and linked worktree are both inside the pinned repository.
	if res := call(map[string]any{
		"action": "record", "project_path": filepath.Join(repoA, "core"), "kind": "invariant",
		"summary": "PINNED_SUBDIR_RECORD", "paths": []string{"core/engine.go"},
	}); res.IsError {
		t.Fatalf("same-repo subdir must be allowed, got: %s", text(res))
	}
	if res := call(map[string]any{"action": "list", "project_path": wtA}); res.IsError || !strings.Contains(text(res), "PINNED_SUBDIR_RECORD") {
		t.Fatalf("same-repo worktree must be allowed and share the store, got err=%v text=%s", res.IsError, text(res))
	}

	// Another repository and a same-root clone are both rejected.
	for name, target := range map[string]string{"repoB": repoB, "cloneA": repoClone} {
		res := call(map[string]any{"action": "list", "project_path": target})
		if !res.IsError || !strings.Contains(text(res), "escapes pinned repository") {
			t.Fatalf("%s must be rejected under --restrict-to-default-repo, got err=%v text=%s", name, res.IsError, text(res))
		}
	}

	// --require-project-path wiring: a pinned --repo still refuses implicit project_path calls.
	reqTransport := &mcp.CommandTransport{Command: exec.CommandContext(ctx, binPath, "mcp", "--repo", repoA, "--require-project-path")}
	reqClient := mcp.NewClient(&mcp.Implementation{Name: "wp2-require-path-client", Version: "0.1"}, nil)
	reqSess, err := reqClient.Connect(ctx, reqTransport, nil)
	if err != nil {
		t.Fatalf("stdio MCP connect (--require-project-path) failed: %v", err)
	}
	t.Cleanup(func() { _ = reqSess.Close() })
	reqRes, err := reqSess.CallTool(ctx, &mcp.CallToolParams{Name: "engram", Arguments: map[string]any{"action": "list"}})
	if err != nil || !reqRes.IsError || !strings.Contains(text(reqRes), "project_path is required") {
		t.Fatalf("--require-project-path must reject implicit project_path, got err=%v res=%+v", err, reqRes)
	}

	// Missing --repo or a non-Git --repo must fail closed at startup with exit 2.
	if code, out := runEngramBinary(t, binPath, "mcp", "--restrict-to-default-repo"); code != 2 || !strings.Contains(out, "--restrict-to-default-repo requires --repo") {
		t.Fatalf("expected exit 2 without --repo, got code=%d out=%s", code, out)
	}
	nonGit := t.TempDir()
	if code, out := runEngramBinary(t, binPath, "mcp", "--repo", nonGit, "--restrict-to-default-repo"); code != 2 || !strings.Contains(out, "--restrict-to-default-repo requires --repo") {
		t.Fatalf("expected exit 2 for non-Git --repo, got code=%d out=%s", code, out)
	}
}

// 5. [WP2 probe 4 CLI flags] mcp-config emits both confinement topologies and rejects bad flags.
func TestMCPConfigEmitsConfinementFlags(t *testing.T) {
	workspace := t.TempDir()
	repo := initCLIRepoAt(t, filepath.Join(workspace, "repoA"))
	outside := initCLIRepoAt(t, filepath.Join(t.TempDir(), "outsideRepo"))
	secondRoot := t.TempDir()
	repoInSecond := initCLIRepoAt(t, filepath.Join(secondRoot, "repoC"))

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}
	argsOf := func(out string) []string {
		t.Helper()
		var cfg struct {
			MCPServers map[string]struct {
				Args []string `json:"args"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(out), &cfg); err != nil {
			t.Fatalf("parse mcp-config json: %v\n%s", err, out)
		}
		return cfg.MCPServers["engram"].Args
	}

	// Topology A: single-repo pinning.
	code, out, errOut := run("mcp-config", "--repo", repo, "--restrict-to-default-repo")
	if code != 0 {
		t.Fatalf("mcp-config --restrict-to-default-repo failed (%d): %s", code, errOut)
	}
	if got, want := strings.Join(argsOf(out), " "), "mcp --repo "+repo+" --restrict-to-default-repo"; got != want {
		t.Fatalf("single-repo config args = %q, want %q", got, want)
	}

	// Topology B: multi-repo allow-list without --repo forces an explicit project_path.
	code, out, errOut = run("mcp-config", "--allowed-roots", workspace)
	if code != 0 {
		t.Fatalf("mcp-config --allowed-roots failed (%d): %s", code, errOut)
	}
	if got, want := strings.Join(argsOf(out), " "), "mcp --allowed-roots "+workspace+" --require-project-path"; got != want {
		t.Fatalf("whitelist config args = %q, want %q", got, want)
	}

	// Conflicting or malformed boundary flags fail closed with exit 2.
	bad := [][]string{
		{"mcp-config", "--restrict-to-default-repo"},
		{"mcp-config", "--allowed-roots", "relative/dir"},
		{"mcp-config", "--allowed-roots", filepath.Join(workspace, "does-not-exist")},
		// An explicitly passed but empty/blank/comma-only allow-list must not degrade to no sandbox.
		{"mcp-config", "--allowed-roots", ""},
		{"mcp-config", "--allowed-roots", " "},
		{"mcp-config", "--allowed-roots", ","},
		// A pinned default repo outside the allow-list would bypass the sandbox for implicit calls.
		{"mcp-config", "--repo", outside, "--allowed-roots", workspace},
	}
	for _, args := range bad {
		if code, _, errOut := run(args...); code != 2 || !strings.HasPrefix(errOut, "error: ") {
			t.Fatalf("%v: expected exit 2 with an error line, got code=%d err=%q", args, code, errOut)
		}
	}

	// Two comma-separated roots: a --repo inside the second root is accepted and both roots are kept.
	code, out, errOut = run("mcp-config", "--repo", repoInSecond, "--allowed-roots", workspace+","+secondRoot)
	if code != 0 {
		t.Fatalf("mcp-config with a two-root allow-list failed (%d): %s", code, errOut)
	}
	if got, want := strings.Join(argsOf(out), " "), "mcp --repo "+repoInSecond+" --allowed-roots "+workspace+","+secondRoot; got != want {
		t.Fatalf("two-root config args = %q, want %q", got, want)
	}
}

// 7. [WP2 probes A/C + empty allow-list] `engram mcp` fails closed (exit 2) on an empty, blank,
// or comma-only --allowed-roots and on a --repo that escapes --allowed-roots.
func TestCompiledBinaryMCPAllowedRootsFailClosed(t *testing.T) {
	binPath := buildEngramTestBinary(t)
	workspace := t.TempDir()
	initCLIRepoAt(t, filepath.Join(workspace, "repoA"))
	outside := initCLIRepoAt(t, filepath.Join(t.TempDir(), "outsideRepo"))

	bad := [][]string{
		{"mcp", "--allowed-roots", ""},
		{"mcp", "--allowed-roots", " "},
		{"mcp", "--allowed-roots", ","},
		{"mcp", "--repo", outside, "--allowed-roots", workspace},
		{"mcp-config", "--repo", outside, "--allowed-roots", workspace},
		{"mcp-config", "--allowed-roots", ""},
		{"mcp-config", "--allowed-roots", " "},
		{"mcp-config", "--allowed-roots", ","},
	}
	for _, args := range bad {
		if code, out := runEngramBinary(t, binPath, args...); code != 2 || !strings.HasPrefix(out, "error: ") {
			t.Fatalf("%v: expected exit 2 with an error line, got code=%d out=%s", args, code, out)
		}
	}
}

// 6. [WP2 probe 6] check-diff keeps its non-blocking exit 0 / strict exit 3 contract.
func TestCompiledBinaryCheckDiffExitContract(t *testing.T) {
	binPath := buildEngramTestBinary(t)
	repo := initCLIRepoAt(t, filepath.Join(t.TempDir(), "clirepo"))

	if code, out := runEngramBinary(t, binPath, "--repo", repo, "record", "--kind", "invariant",
		"--summary", "Engine stays idempotent", "--paths", "core/engine.go"); code != 0 {
		t.Fatalf("record failed (%d): %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(repo, "core", "engine.go"), []byte("package core\nfunc Step() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if code, out := runEngramBinary(t, binPath, "check-diff", "--repo", repo); code != 0 || !strings.Contains(out, "Invariants (MUST PRESERVE)") {
		t.Fatalf("default check-diff must exit 0 with the invariant list, got code=%d:\n%s", code, out)
	}
	if code, out := runEngramBinary(t, binPath, "check-diff", "--repo", repo, "--strict-invariants"); code != 3 {
		t.Fatalf("--strict-invariants must exit 3 on a matching invariant, got code=%d:\n%s", code, out)
	}
	// A non-Git directory is a hard error (exit 1), so gate wrappers must skip it explicitly
	// via `git rev-parse --is-inside-work-tree` instead of relying on check-diff to no-op.
	if code, out := runEngramBinary(t, binPath, "check-diff", "--repo", t.TempDir()); code != 1 {
		t.Fatalf("check-diff on a non-git dir must exit 1, got code=%d:\n%s", code, out)
	}
}

// 8. [read-only probe 5] Real stdio subprocess: `engram mcp --read-only --allowed-roots <root>
// --require-project-path` serves reads from an initialized store, refuses every write action,
// and leaves an uninitialized repository with zero on-disk footprint.
func TestCompiledBinaryMCPReadOnlyRole(t *testing.T) {
	ctx := context.Background()
	binPath := buildEngramTestBinary(t)
	workspace := t.TempDir()
	seeded := initCLIRepoAt(t, filepath.Join(workspace, "seeded"))
	blank := initCLIRepoAt(t, filepath.Join(workspace, "blank"))

	if code, out := runEngramBinary(t, binPath, "--repo", seeded, "record", "--kind", "invariant",
		"--summary", "READONLY_SUBPROCESS_INVARIANT", "--paths", "core/engine.go"); code != 0 {
		t.Fatalf("seed record failed (%d): %s", code, out)
	}
	blankEngram := filepath.Join(blank, ".git", "engram")
	if _, err := os.Stat(blankEngram); !os.IsNotExist(err) {
		t.Fatalf("fixture precondition: %s must not exist (err=%v)", blankEngram, err)
	}

	transport := &mcp.CommandTransport{
		Command: exec.CommandContext(ctx, binPath, "mcp", "--read-only", "--allowed-roots", workspace, "--require-project-path"),
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "readonly-e2e-client", Version: "0.1"}, nil)
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio MCP connect failed: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "engram", Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%v) transport error: %v", args["action"], err)
		}
		return res
	}
	text := func(res *mcp.CallToolResult) string {
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return b.String()
	}

	// Read actions on an initialized store succeed.
	recall := call(map[string]any{"action": "recall", "project_path": seeded, "paths": []string{"core/engine.go"}})
	if recall.IsError || !strings.Contains(text(recall), "READONLY_SUBPROCESS_INVARIANT") {
		t.Fatalf("read-only recall must return the seeded record, got err=%v text=%s", recall.IsError, text(recall))
	}
	for _, args := range []map[string]any{
		{"action": "prime", "project_path": seeded},
		{"action": "list", "project_path": seeded},
		{"action": "audit", "project_path": seeded},
		{"action": "doctor", "project_path": seeded},
	} {
		if res := call(args); res.IsError {
			t.Fatalf("%v must succeed in read-only mode, got: %s", args["action"], text(res))
		}
	}

	// Write actions and mutating flags are refused.
	for _, args := range []map[string]any{
		{"action": "record", "project_path": seeded, "kind": "invariant", "summary": "SUBPROCESS_WRITE", "paths": []string{"core/engine.go"}},
		{"action": "archive", "project_path": seeded, "id": "mem_x"},
		{"action": "sync_push", "project_path": seeded},
		{"action": "audit", "project_path": seeded, "archive_merged_dead_ends": true},
		{"action": "consolidate", "project_path": seeded, "apply": true},
		{"action": "doctor", "project_path": seeded, "fix": true},
	} {
		res := call(args)
		if !res.IsError || !strings.Contains(text(res), "read-only mode") {
			t.Fatalf("%v must be refused in read-only mode, got err=%v text=%s", args["action"], res.IsError, text(res))
		}
	}

	// An uninitialized repository fails closed and gains no directory, database, or sidecar.
	if res := call(map[string]any{"action": "list", "project_path": blank}); !res.IsError || !strings.Contains(text(res), "read-only mode") {
		t.Fatalf("read-only list on an uninitialized repo must fail closed, got err=%v text=%s", res.IsError, text(res))
	}
	if _, err := os.Stat(blankEngram); !os.IsNotExist(err) {
		t.Fatalf("read-only subprocess created %s (err=%v)", blankEngram, err)
	}
	if res := call(map[string]any{"action": "record", "project_path": blank, "kind": "invariant", "summary": "BLANK_WRITE", "paths": []string{"core/engine.go"}}); !res.IsError {
		t.Fatalf("read-only record on an uninitialized repo must fail, got: %s", text(res))
	}
	if _, err := os.Stat(blankEngram); !os.IsNotExist(err) {
		t.Fatalf("refused read-only record created %s (err=%v)", blankEngram, err)
	}

	// mcp-config emits the same flag so generated hubs stay read-only.
	code, out, errOut := runMCPConfigJSON(t, "mcp-config", "--read-only", "--allowed-roots", workspace)
	if code != 0 {
		t.Fatalf("mcp-config --read-only failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "--read-only") || !strings.Contains(out, "--require-project-path") {
		t.Fatalf("mcp-config must emit --read-only with the confinement flags, got: %s", out)
	}
}

// runMCPConfigJSON runs the CLI in-process and returns code/stdout/stderr for config assertions.
func runMCPConfigJSON(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String()
}
