package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/version"
)

func setupCLIRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "clirepo")
	if err := os.MkdirAll(filepath.Join(dir, "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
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
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "core", "engine.go"), []byte("package core\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "chore: initial core\n\nEngram-Invariant: Engine state transitions must be idempotent")
	return dir
}

func TestCLILifecycle(t *testing.T) {
	ctx := context.Background()
	repo := setupCLIRepo(t)

	execCLI := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(ctx, append([]string{"--repo", repo}, args...), strings.NewReader(stdin), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// init
	code, out, errOut := execCLI("", "init", "--json")
	if code != 0 {
		t.Fatalf("init failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, `"active_records": 0`) {
		t.Fatalf("unexpected init json: %s", out)
	}

	// hook extract from initial commit trailer
	code, out, errOut = execCLI("", "hook", "extract", "HEAD")
	if code != 0 || !strings.Contains(out, "Extracted 1") {
		t.Fatalf("hook extract failed (%d): out=%q err=%q", code, out, errOut)
	}

	// record with JSON output
	code, out, errOut = execCLI("", "record", "--kind", "decision", "--summary", "Use WAL mode for multi-worktree access", "--paths", "core/**", "--json")
	if code != 0 {
		t.Fatalf("record failed (%d): %s", code, errOut)
	}
	var recRes service.RecordResult
	if err := json.Unmarshal([]byte(out), &recRes); err != nil || recRes.Record.ID == "" {
		t.Fatalf("parse record json failed: %v (%s)", err, out)
	}

	// recall with JSON output
	code, out, errOut = execCLI("", "recall", "--paths", "core/engine.go", "--json")
	if code != 0 {
		t.Fatalf("recall failed (%d): %s", code, errOut)
	}
	var recallOut service.RecallOutput
	if err := json.Unmarshal([]byte(out), &recallOut); err != nil || len(recallOut.Records) != 2 {
		t.Fatalf("expected 2 recalled records, got err=%v out=%s", err, out)
	}

	// show, list, audit, export, sync push, archive
	if code, _, errOut = execCLI("", "show", recRes.Record.ID); code != 0 {
		t.Fatalf("show failed: %s", errOut)
	}
	if code, _, errOut = execCLI("", "list", "--status", "active"); code != 0 {
		t.Fatalf("list failed: %s", errOut)
	}
	if code, _, errOut = execCLI("", "audit", "--json"); code != 0 {
		t.Fatalf("audit failed: %s", errOut)
	}
	code, exported, errOut := execCLI("", "export")
	if code != 0 || len(strings.Split(strings.TrimSpace(exported), "\n")) != 2 {
		t.Fatalf("export failed (%d): out=%q err=%q", code, exported, errOut)
	}
	if code, _, errOut = execCLI("", "sync", "push"); code != 0 {
		t.Fatalf("sync push failed: %s", errOut)
	}
	if code, _, errOut = execCLI("", "archive", recRes.Record.ID); code != 0 {
		t.Fatalf("archive failed: %s", errOut)
	}
	if code, out, errOut = execCLI("", "hook", "snippet"); code != 0 || !strings.Contains(out, "engram hook extract HEAD") {
		t.Fatalf("hook snippet failed: out=%q err=%q", out, errOut)
	}
}

func TestCLIVersionReadsVersionVar(t *testing.T) {
	prev := version.Version
	version.Version = "9.9.9-test"
	defer func() { version.Version = prev }()

	// `version` subcommand must print the injected version.
	var out, errBuf bytes.Buffer
	if code := Run(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 || out.String() != "engram 9.9.9-test\n" {
		t.Fatalf("engram version: code=%d out=%q err=%q, want %q", code, out.String(), errBuf.String(), "engram 9.9.9-test\n")
	}

	// `--help` usage output (printUsage) must also render the injected version.
	out.Reset()
	if code := Run(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.HasPrefix(out.String(), "engram 9.9.9-test — ") {
		t.Fatalf("engram --help: code=%d out=%q err=%q, want prefix %q", code, out.String(), errBuf.String(), "engram 9.9.9-test — ")
	}
}
