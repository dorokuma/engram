package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/service"
)

func TestCLIV2TopTierWorkflow(t *testing.T) {
	ctx := context.Background()
	repo := setupCLIRepo(t)

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(ctx, append([]string{"--repo", repo}, args...), strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// Record 2 entries
	c1, o1, e1 := execCLI("record", "--kind", "invariant", "--summary", "Engine commits state atomically", "--detail", "Never leave partial WAL writes", "--paths", "core/engine.go", "--json")
	if c1 != 0 {
		t.Fatalf("record 1 failed: %s", e1)
	}
	var r1 service.RecordResult
	_ = json.Unmarshal([]byte(o1), &r1)

	c2, o2, e2 := execCLI("record", "--kind", "pitfall", "--summary", "Avoid nested transactions in engine loop", "--paths", "core/**", "--json")
	if c2 != 0 {
		t.Fatalf("record 2 failed: %s", e2)
	}
	var r2 service.RecordResult
	_ = json.Unmarshal([]byte(o2), &r2)

	// link & graph
	if code, out, errOut := execCLI("link", r2.Record.ID, "depends_on", r1.Record.ID, "--note", "same tx boundary"); code != 0 || !strings.Contains(out, "depends_on") {
		t.Fatalf("link failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execCLI("graph", r1.Record.ID, "--depth", "2"); code != 0 || !strings.Contains(out, r2.Record.ID) {
		t.Fatalf("graph failed (%d): out=%q err=%q", code, out, errOut)
	}

	// prime, timeline, multi-ID show, index recall
	if code, out, errOut := execCLI("prime", "--max-tokens", "400"); code != 0 || !strings.Contains(out, "Engram Living Memory Briefing") {
		t.Fatalf("prime failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execCLI("timeline", "--anchor", r1.Record.ID); code != 0 || !strings.Contains(out, r2.Record.ID) {
		t.Fatalf("timeline failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execCLI("show", r1.Record.ID, r2.Record.ID); code != 0 || !strings.Contains(out, "Never leave partial") {
		t.Fatalf("batch show failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execCLI("recall", "--paths", "core/engine.go", "--detail", "index"); code != 0 || !strings.Contains(out, "[index]") {
		t.Fatalf("index recall failed (%d): out=%q err=%q", code, out, errOut)
	}

	// Modify core/engine.go and verify check-diff + --strict-invariants exit code 3!
	if err := os.WriteFile(filepath.Join(repo, "core", "engine.go"), []byte("package core\nfunc Step() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := execCLI("check-diff"); code != 0 || !strings.Contains(out, "Invariants (MUST PRESERVE)") {
		t.Fatalf("check-diff failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := execCLI("check-diff", "--strict-invariants"); code != 3 {
		t.Fatalf("expected check-diff --strict-invariants exit 3, got %d", code)
	}

	// Dual sync ledger (.engram/ledger.jsonl) + consolidate + doctor --fix + agent hook generators
	if code, out, errOut := execCLI("sync", "push", "--ledger"); code != 0 || !strings.Contains(out, ".engram/ledger.jsonl") {
		t.Fatalf("sync push --ledger failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execCLI("sync", "pull", "--ledger"); code != 0 || !strings.Contains(out, "Pulled sync ledger") {
		t.Fatalf("sync pull --ledger failed (%d): out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := execCLI("consolidate"); code != 0 {
		t.Fatalf("consolidate failed (%d): %s", code, errOut)
	}
	if code, out, errOut := execCLI("doctor", "--fix"); code != 0 || !strings.Contains(out, "healthy=true") {
		t.Fatalf("doctor --fix failed (%d): out=%q err=%q", code, out, errOut)
	}
	for _, agent := range []string{"claude", "agy", "cursor", "codex", "git"} {
		if code, out, errOut := execCLI("hook", "agent", agent); code != 0 || strings.TrimSpace(out) == "" {
			t.Fatalf("hook agent %s failed (%d): err=%q", agent, code, errOut)
		}
	}
}
