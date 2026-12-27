package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
)

type cliRunner struct {
	t    *testing.T
	repo string
}

func newRunner(t *testing.T) cliRunner {
	t.Helper()
	return cliRunner{t: t, repo: setupCLIRepo(t)}
}

func (r cliRunner) run(stdin string, args ...string) (int, string, string) {
	r.t.Helper()
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), append([]string{"--repo", r.repo}, args...), strings.NewReader(stdin), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func (r cliRunner) record(summary string, extra ...string) memory.Record {
	r.t.Helper()
	args := append([]string{"record", "--kind", "decision", "--summary", summary, "--paths", "core/engine.go", "--json"}, extra...)
	code, out, errOut := r.run("", args...)
	if code != 0 {
		r.t.Fatalf("record %q failed (%d): %s", summary, code, errOut)
	}
	var res service.RecordResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Record.ID == "" {
		r.t.Fatalf("parse record json: %v (%s)", err, out)
	}
	return res.Record
}

func (r cliRunner) git(args ...string) {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.repo}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=CLI Test", "GIT_AUTHOR_EMAIL=cli@example.com",
		"GIT_COMMITTER_NAME=CLI Test", "GIT_COMMITTER_EMAIL=cli@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (r cliRunner) managedDB() string { return filepath.Join(r.repo, ".git", "engram", "engram.db") }

func (r cliRunner) assertNoDB() {
	r.t.Helper()
	if _, err := os.Stat(r.managedDB()); !os.IsNotExist(err) {
		r.t.Fatalf("expected no database to be created at %s (stat err=%v)", r.managedDB(), err)
	}
}

func TestParseInterspersedDoubleDashTerminator(t *testing.T) {
	cases := []struct {
		args     []string
		wantPos  []string
		wantJSON bool
	}{
		{[]string{"--", "WAL", "--json"}, []string{"WAL", "--json"}, false},
		{[]string{"WAL", "--", "-race"}, []string{"WAL", "-race"}, false},
		{[]string{"--", "--foo", "--bar"}, []string{"--foo", "--bar"}, false},
		{[]string{"id1", "--json", "--", "--json"}, []string{"id1", "--json"}, true},
		{[]string{"--", "--"}, []string{"--"}, false},
		{[]string{"a", "--depth", "3", "b", "--json"}, []string{"a", "b"}, true},
		{[]string{"--note", "--", "x"}, []string{"x"}, false},
	}
	for _, tc := range cases {
		fs := newFS("t", io.Discard)
		asJSON := fs.Bool("json", false, "")
		fs.Int("depth", 2, "")
		fs.String("note", "", "")
		pos, err := parseInterspersed(fs, tc.args)
		if err != nil {
			t.Fatalf("%v: unexpected error %v", tc.args, err)
		}
		if strings.Join(pos, "\x00") != strings.Join(tc.wantPos, "\x00") || *asJSON != tc.wantJSON {
			t.Fatalf("%v: got pos=%q json=%v, want pos=%q json=%v", tc.args, pos, *asJSON, tc.wantPos, tc.wantJSON)
		}
	}
	fs := newFS("t", io.Discard)
	if _, err := parseInterspersed(fs, []string{"x", "-race"}); err == nil {
		t.Fatal("expected unknown flag error without -- terminator")
	}
}

func TestSearchAndShowHonorDoubleDash(t *testing.T) {
	r := newRunner(t)
	rec := r.record("Use WAL journaling for shared worktree access")

	code, out, errOut := r.run("", "search", "--", "WAL", "--json")
	if code != 0 || strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Fatalf("search -- WAL --json must treat --json literally (code=%d out=%q err=%q)", code, out, errOut)
	}
	for _, args := range [][]string{{"search", "--", "WAL", "-race"}, {"search", "--", "--foo", "--bar"}} {
		if code, _, errOut := r.run("", args...); code != 0 {
			t.Fatalf("%v: expected rc=0, got %d err=%q", args, code, errOut)
		}
	}
	// "--json" after -- is an ID, not a flag: it is missing, so show must fail loudly.
	code, out, errOut = r.run("", "show", "--", rec.ID, "--json")
	if code != 1 || out != "" || !strings.Contains(errOut, "--json") {
		t.Fatalf("show -- id --json: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestFlagOnlyCommandsRejectExtraPositionals(t *testing.T) {
	r := newRunner(t)
	cases := [][]string{
		{"init", "extra"},
		{"prime", "extra"},
		{"record", "extra", "--kind", "decision", "--summary", "x", "--paths", "core/engine.go"},
		{"recall", "WAL", "--json"},
		{"timeline", "extra"},
		{"check-diff", "HEAD", "--strict-invariants"},
		{"status", "extra"},
		{"audit", "extra"},
		{"consolidate", "extra"},
		{"doctor", "extra"},
		{"list", "extra"},
		{"export", "/tmp/out.jsonl"},
		{"import", "/tmp/missing.jsonl"},
		{"sync", "push", "extra", "--ledger"},
		{"mcp", "extra"},
		{"mcp-config", "extra"},
		{"hook", "extract", "HEAD", "extra"},
		{"hook", "snippet", "extra"},
		{"hook", "agent"},
		{"hook", "agent", "claude", "extra"},
	}
	for _, args := range cases {
		code, out, errOut := r.run("", args...)
		if code != 2 {
			t.Fatalf("%v: expected exit 2, got %d (out=%q err=%q)", args, code, out, errOut)
		}
		if strings.Count(strings.TrimSpace(errOut), "\n") != 0 || !strings.HasPrefix(errOut, "error: ") {
			t.Fatalf("%v: expected a single error line, got %q", args, errOut)
		}
	}
	r.assertNoDB()
}

func TestCheckDiffTrailingStrictFlagIsNotSwallowed(t *testing.T) {
	r := newRunner(t)
	if code, _, errOut := r.run("", "record", "--kind", "invariant", "--summary", "Engine stays idempotent", "--paths", "core/engine.go"); code != 0 {
		t.Fatalf("record failed: %s", errOut)
	}
	if err := os.WriteFile(filepath.Join(r.repo, "core", "engine.go"), []byte("package core\nfunc X() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := r.run("", "check-diff", "--strict-invariants"); code != 3 {
		t.Fatalf("expected strict exit 3, got %d", code)
	}
	if code, _, _ := r.run("", "check-diff", "HEAD", "--strict-invariants"); code != 2 {
		t.Fatalf("check-diff HEAD --strict-invariants must be a usage error (2), got %d", code)
	}
}

func TestExportOutIsAtomicAndPrivate(t *testing.T) {
	r := newRunner(t)
	good := r.record("Good exportable decision")

	// Clean export over an existing loose 0644 file replaces it with a 0600 file.
	outDir := t.TempDir()
	clean := filepath.Join(outDir, "clean.jsonl")
	if err := os.WriteFile(clean, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := r.run("", "export", "--out", clean); code != 0 {
		t.Fatalf("export --out failed: %s", errOut)
	}
	st, err := os.Stat(clean)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 export file, got %v (err=%v)", st.Mode().Perm(), err)
	}
	data, _ := os.ReadFile(clean)
	if !strings.Contains(string(data), good.ID) || strings.Contains(string(data), "stale") {
		t.Fatalf("unexpected export content: %q", data)
	}

	// Inject a record the firewall must block on export (bypassing Record's own firewall).
	s, err := store.Open(r.managedDB())
	if err != nil {
		t.Fatal(err)
	}
	pem := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END " + "RSA PRIVATE KEY-----"
	if _, err := s.Insert(context.Background(), memory.Record{
		RepoID: good.RepoID, Kind: memory.KindPitfall, Summary: "leaked key", Detail: pem,
		PathGlobs: []string{"core/engine.go"},
	}); err != nil {
		t.Fatalf("inject secret record: %v", err)
	}
	_ = s.Close()

	backup := filepath.Join(outDir, "backup.jsonl")
	if err := os.WriteFile(backup, []byte("OLD GOOD BACKUP\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := r.run("", "export", "--out", backup)
	if code == 0 || out != "" || !strings.Contains(errOut, "firewall") {
		t.Fatalf("expected firewall failure, got code=%d out=%q err=%q", code, out, errOut)
	}
	data, _ = os.ReadFile(backup)
	st, _ = os.Stat(backup)
	if string(data) != "OLD GOOD BACKUP\n" || st.Mode().Perm() != 0o644 {
		t.Fatalf("existing backup was clobbered: %q mode=%v", data, st.Mode().Perm())
	}
	entries, _ := os.ReadDir(outDir)
	if len(entries) != 2 {
		t.Fatalf("temp files leaked in output dir: %v", entries)
	}
	// Stdout export must not leak partial JSONL either.
	if code, out, _ := r.run("", "export"); code == 0 || out != "" {
		t.Fatalf("stdout export leaked partial output: code=%d out=%q", code, out)
	}
}

func buildEngramBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "engram-test-bin")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/engram").CombinedOutput(); err != nil {
		t.Fatalf("build binary failed: %v\n%s", err, out)
	}
	return bin
}

func TestMCPSignalShutdownExitsCleanly(t *testing.T) {
	r := newRunner(t)
	bin := buildEngramBinary(t)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		cmd := exec.Command(bin, "mcp", "--repo", r.repo)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}` + "\n"
		if _, err := io.WriteString(stdin, init); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil || !strings.Contains(line, `"id":1`) {
			t.Fatalf("initialize response: %q err=%v", line, err)
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil || stderr.Len() != 0 {
				t.Fatalf("%v: expected rc=0 and empty stderr, got err=%v stderr=%q", sig, err, stderr.String())
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("%v: mcp did not exit", sig)
		}
		_ = stdin.Close()
	}
}

func TestDoctorReadOnlyPermsAndBrokenDB(t *testing.T) {
	r := newRunner(t)

	// Uninitialized store: structured unhealthy report, no DB created.
	code, out, _ := r.run("", "doctor", "--json")
	var rep service.DoctorReport
	if code != 1 || json.Unmarshal([]byte(out), &rep) != nil || rep.Healthy {
		t.Fatalf("uninitialized doctor: code=%d out=%q", code, out)
	}
	r.assertNoDB()

	r.record("Doctor perms check")
	dir := filepath.Dir(r.managedDB())
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.managedDB(), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = r.run("", "doctor", "--json")
	rep = service.DoctorReport{}
	if code != 1 || json.Unmarshal([]byte(out), &rep) != nil || rep.Healthy || rep.Integrity.DirModeOK || rep.Integrity.FileModeOK {
		t.Fatalf("read-only doctor must report loose perms: code=%d out=%q", code, out)
	}
	dst, _ := os.Stat(dir)
	fst, _ := os.Stat(r.managedDB())
	if dst.Mode().Perm() != 0o755 || fst.Mode().Perm() != 0o644 {
		t.Fatalf("doctor without --fix mutated perms: dir=%v file=%v", dst.Mode().Perm(), fst.Mode().Perm())
	}
	code, out, errOut := r.run("", "doctor", "--fix")
	if code != 0 || !strings.Contains(out, "healthy=true") || !strings.Contains(out, "sidecars0600=true") {
		t.Fatalf("doctor --fix: code=%d out=%q err=%q", code, out, errOut)
	}
	dst, _ = os.Stat(dir)
	fst, _ = os.Stat(r.managedDB())
	if dst.Mode().Perm() != 0o700 || fst.Mode().Perm() != 0o600 {
		t.Fatalf("doctor --fix did not repair perms: dir=%v file=%v", dst.Mode().Perm(), fst.Mode().Perm())
	}

	// Corrupt override DB: structured JSON with healthy=false instead of an open crash.
	corrupt := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corrupt, bytes.Repeat([]byte("not a sqlite database "), 256), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = r.run("", "--db", corrupt, "doctor", "--json")
	rep = service.DoctorReport{}
	if code != 1 || json.Unmarshal([]byte(out), &rep) != nil || rep.Healthy || rep.Integrity.SQLiteIntegrityOK {
		t.Fatalf("corrupt doctor: code=%d out=%q", code, out)
	}
}

func TestShowMissingIDsFailLoudly(t *testing.T) {
	r := newRunner(t)
	a := r.record("Show target A")
	b := r.record("Show target B for batch", "--force")

	code, out, _ := r.run("", "show", a.ID, "--json")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Fatalf("single show must emit object: code=%d out=%q", code, out)
	}
	code, out, _ = r.run("", "show", a.ID, b.ID, a.ID, "--json")
	var items []memory.ScoredRecord
	if code != 0 || json.Unmarshal([]byte(out), &items) != nil || len(items) != 2 {
		t.Fatalf("multi show: code=%d out=%q", code, out)
	}
	for _, args := range [][]string{{"show", "mem_no1"}, {"show", "mem_no1", "mem_no2"}, {"show", a.ID, "mem_no1", "--json"}} {
		code, out, errOut := r.run("", args...)
		if code != 1 || out != "" || !strings.Contains(errOut, "mem_no1") {
			t.Fatalf("%v: expected loud failure naming mem_no1, got code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
}

func TestMCPConfigHonorsGlobalRepoAndDB(t *testing.T) {
	for _, args := range [][]string{
		{"--repo", "/tmp/r", "--db", "/tmp/x.db", "mcp-config"},
		{"-repo", "/tmp/r", "-db=/tmp/x.db", "mcp-config"},
		{"mcp-config", "--repo", "/tmp/r", "--db", "/tmp/x.db"},
	} {
		var out, errBuf bytes.Buffer
		if code := Run(context.Background(), args, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("%v: code=%d err=%q", args, code, errBuf.String())
		}
		var cfg struct {
			MCPServers map[string]struct {
				Args []string `json:"args"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal(out.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(cfg.MCPServers["engram"].Args, " ")
		if got != "mcp --repo /tmp/r --db /tmp/x.db" {
			t.Fatalf("%v: args=%q", args, got)
		}
	}
}

func TestSyncAndHookHelpWithoutDB(t *testing.T) {
	r := newRunner(t)
	helps := [][]string{
		{"sync", "--help"}, {"sync", "-h"}, {"sync", "push", "--help"},
		{"hook", "--help"}, {"hook", "-h"}, {"hook", "agent", "--help"},
		{"hook", "snippet", "--help"}, {"hook", "extract", "--help"},
		{"list", "-h"},
	}
	for _, args := range helps {
		code, out, errOut := r.run("", args...)
		if code != 0 || !strings.Contains(out, "Usage") || errOut != "" {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errOut)
		}
		if strings.Contains(out, "post-commit snippet (never") {
			t.Fatalf("%v: help must not print the snippet itself", args)
		}
	}
	for _, args := range [][]string{{"sync"}, {"sync", "bogus"}, {"sync", "--ledger"}, {"hook"}, {"hook", "bogus"}, {"hook", "agent", "bogus"}} {
		if code, _, _ := r.run("", args...); code != 2 {
			t.Fatalf("%v: expected exit 2, got %d", args, code)
		}
	}
	r.assertNoDB()

	r.record("Ledger sync target")
	for _, args := range [][]string{{"sync", "--ledger", "push"}, {"sync", "push", "--ledger"}} {
		if code, out, errOut := r.run("", args...); code != 0 || !strings.Contains(out, "ledger.jsonl") {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	// Subcommand --repo before action must also work without global --repo.
	var syncOut, syncErr bytes.Buffer
	if code := Run(context.Background(), []string{"sync", "--repo", r.repo, "--ledger", "push"}, strings.NewReader(""), &syncOut, &syncErr); code != 0 || !strings.Contains(syncOut.String(), "ledger.jsonl") {
		t.Fatalf("sync --repo before action: code=%d out=%q err=%q", code, syncOut.String(), syncErr.String())
	}
	code, out, errOut := r.run("", "sync", "--ledger", "pull", "--json")
	if code != 0 || !strings.Contains(out, `"imported"`) {
		t.Fatalf("sync --ledger pull --json: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestJSONEmptySlicesNeverNull(t *testing.T) {
	r := newRunner(t)
	r.git("commit", "--allow-empty", "-m", "chore: no trailers here")

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list", "--json"}, "[]"},
		{[]string{"hook", "extract", "HEAD", "--json"}, "[]"},
		{[]string{"timeline", "--json"}, "[]"},
	} {
		code, out, errOut := r.run("", tc.args...)
		if code != 0 || strings.TrimSpace(out) != tc.want {
			t.Fatalf("%v: code=%d out=%q err=%q", tc.args, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"recall", "--json"}, {"check-diff", "--json"}, {"search", "nothing", "--json"}, {"prime", "--json"}, {"audit", "--json"}} {
		code, out, errOut := r.run("", args...)
		if code != 0 || strings.Contains(out, "null") {
			t.Fatalf("%v: unexpected null in JSON: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	rec := r.record("Lonely graph node")
	code, out, errOut := r.run("", "graph", rec.ID, "--json")
	if code != 0 || !strings.Contains(out, `"edges": []`) {
		t.Fatalf("graph edges must be []: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestFlagValueValidation(t *testing.T) {
	r := newRunner(t)
	a := r.record("Timeline A")
	b := r.record("Timeline B entry", "--force")
	r.record("Timeline C entry here", "--force")
	if code, _, errOut := r.run("", "archive", a.ID); code != 0 {
		t.Fatalf("archive: %s", errOut)
	}

	usage := [][]string{
		{"list", "--status", "bogus"},
		{"list", "--kind", "bogus"},
		{"recall", "--kind", "bogus"},
		{"search", "x", "--kind", "bogus"},
		{"timeline", "--kind", "bogus"},
		{"timeline", "--before", "-1"},
		{"record", "--kind", "decision", "--summary", "nan", "--paths", "core/engine.go", "--confidence", "NaN"},
		{"record", "--kind", "decision", "--summary", "inf", "--paths", "core/engine.go", "--confidence", "+Inf"},
		{"record", "--kind", "decision", "--summary", "neg", "--paths", "core/engine.go", "--confidence", "-0.5"},
		{"record", "--kind", "decision", "--summary", "big", "--paths", "core/engine.go", "--confidence", "1.5"},
		{"record", "--kind", "bogus", "--summary", "kind", "--paths", "core/engine.go"},
		{"graph", b.ID, "--depth", "100"},
		{"graph", b.ID, "--depth", "0"},
		{"link", a.ID, "bogus_rel", b.ID},
		{"recall", "--as-of", "yesterday"},
		{"list", "--bogus"},
	}
	for _, args := range usage {
		code, _, errOut := r.run("", args...)
		if code != 2 || strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
			t.Fatalf("%v: expected single-line usage error with exit 2, got %d err=%q", args, code, errOut)
		}
	}

	code, out, _ := r.run("", "list", "--status", " ALL ", "--json")
	var recs []memory.Record
	if code != 0 || json.Unmarshal([]byte(out), &recs) != nil || len(recs) != 3 {
		t.Fatalf("list --status ' ALL ' must include archived: code=%d out=%q", code, out)
	}

	day := b.CreatedAt.UTC().Format("2006-01-02")
	code, out, _ = r.run("", "timeline", "--since", day, "--until", day, "--json")
	var items []memory.ScoredRecord
	if code != 0 || json.Unmarshal([]byte(out), &items) != nil || len(items) < 2 {
		t.Fatalf("timeline --since/--until same day must include that day: code=%d out=%q", code, out)
	}
	code, out, _ = r.run("", "recall", "--as-of", day, "--json")
	if code != 0 || !strings.Contains(out, b.ID) {
		t.Fatalf("recall --as-of YYYY-MM-DD must include that day: code=%d out=%q", code, out)
	}
	code, out, _ = r.run("", "timeline", "--anchor", b.ID, "--before", "0", "--after", "0", "--json")
	items = nil
	if code != 0 || json.Unmarshal([]byte(out), &items) != nil || len(items) != 1 || items[0].Record.ID != b.ID {
		t.Fatalf("timeline --before 0 --after 0 must return only the anchor: code=%d out=%q", code, out)
	}

	start, _ := parseTimeFlag("2026-12-26", false)
	end, _ := parseTimeFlag("2026-12-26", true)
	if !start.Equal(time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)) || !end.Equal(time.Date(2026, 12, 26, 23, 59, 59, 999999999, time.UTC)) {
		t.Fatalf("parseTimeFlag bounds: start=%v end=%v", start, end)
	}
}

func TestImportRejectionsExitNonZero(t *testing.T) {
	r := newRunner(t)
	bad := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := r.run("", "import", "--in", bad); code != 1 || !strings.Contains(errOut, "rejected 1") {
		t.Fatalf("all-rejected import must fail: code=%d err=%q", code, errOut)
	}

	rec := r.record("Importable decision")
	code, exported, errOut := r.run("", "export")
	if code != 0 {
		t.Fatalf("export: %s", errOut)
	}
	mixed := exported + "{not json\n"
	otherDB := filepath.Join(t.TempDir(), "other.db")
	code, out, errOut := r.run(mixed, "--db", otherDB, "import", "--json")
	if code != 0 || !strings.Contains(out, `"imported": 1`) || !strings.Contains(errOut, "warning") {
		t.Fatalf("mixed import without --strict: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := r.run(mixed, "--db", filepath.Join(t.TempDir(), "strict.db"), "import", "--strict"); code != 1 {
		t.Fatalf("mixed import with --strict must fail, got %d", code)
	}
	_ = rec
}

func TestGlobalFlagParsing(t *testing.T) {
	r := newRunner(t)
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}
	if code, out, _ := run("--", "version"); code != 0 || !strings.Contains(out, "engram ") {
		t.Fatalf("engram -- version: code=%d out=%q", code, out)
	}
	if code, out, errOut := run("-repo", r.repo, "list", "--json"); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("-repo: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := run("-repo="+r.repo, "--", "list", "--json"); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("-repo= --: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := run("--bogus", "version"); code != 2 {
		t.Fatalf("unknown global flag: expected 2, got %d", code)
	}
	code, _, errOut := run("--repo", r.repo, "list", "--bogus")
	if code != 2 || strings.Count(errOut, "flag provided but not defined") != 1 || strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
		t.Fatalf("subcommand flag error must be one line with exit 2: code=%d err=%q", code, errOut)
	}
}

func TestMakefileStaticcheckResolution(t *testing.T) {
	makeBin, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make not installed")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not in PATH")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Dir(goBin) + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
	for _, d := range filepath.SplitList(basePath) {
		if _, err := os.Stat(filepath.Join(d, "staticcheck")); err == nil {
			t.Skipf("staticcheck present in base PATH dir %s", d)
		}
	}
	fake := func(dir string) string {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "staticcheck")
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	resolve := func(env ...string) string {
		cmd := exec.Command(makeBin, "-s", "--no-print-directory", "-C", root, "staticcheck-path")
		base := []string{"HOME=" + os.Getenv("HOME"), "GOENV=off", "GOTOOLCHAIN=local", "GOFLAGS=", "GOCACHE=" + t.TempDir()}
		cmd.Env = append(base, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make staticcheck-path: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}

	tmp := t.TempDir()
	emptyGopath := filepath.Join(tmp, "gopath-empty")
	gobinTool := fake(filepath.Join(tmp, "gobin"))
	pathTool := fake(filepath.Join(tmp, "pathbin"))
	gopathTool := fake(filepath.Join(tmp, "gopath", "bin"))

	if got := resolve("PATH="+basePath, "GOPATH="+emptyGopath, "GOBIN="+filepath.Dir(gobinTool)); got != gobinTool {
		t.Fatalf("GOBIN resolution: got %q want %q", got, gobinTool)
	}
	if got := resolve("PATH="+filepath.Dir(pathTool)+string(os.PathListSeparator)+basePath, "GOPATH="+emptyGopath, "GOBIN="+filepath.Dir(gobinTool)); got != pathTool {
		t.Fatalf("PATH resolution: got %q want %q", got, pathTool)
	}
	gopathList := filepath.Dir(filepath.Dir(gopathTool)) + string(os.PathListSeparator) + emptyGopath
	if got := resolve("PATH="+basePath, "GOPATH="+gopathList, "GOBIN="); got != gopathTool {
		t.Fatalf("GOPATH resolution: got %q want %q", got, gopathTool)
	}
	if got := resolve("PATH="+basePath, "GOPATH="+emptyGopath, "GOBIN=", "STATICCHECK=/custom/staticcheck"); got != "/custom/staticcheck" {
		t.Fatalf("STATICCHECK override: got %q", got)
	}
}
