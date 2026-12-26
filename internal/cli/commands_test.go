package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/service"
)

func TestCLISearchStatusVerifySupersedeImportAndConfig(t *testing.T) {
	ctx := context.Background()
	repo := setupCLIRepo(t)

	execCLI := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(ctx, append([]string{"--repo", repo}, args...), strings.NewReader(stdin), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, out, _ := execCLI("", "version"); code != 0 || !strings.Contains(out, "engram ") {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}
	if code, out, _ := execCLI("", "mcp-config", "--binary", "/usr/local/bin/engram"); code != 0 || !strings.Contains(out, `"mcpServers"`) {
		t.Fatalf("mcp-config failed: code=%d out=%q", code, out)
	}
	if code, _, _ := execCLI("", "unknown-cmd"); code != 2 {
		t.Fatalf("expected exit 2 for unknown subcommand, got %d", code)
	}

	// Record two entries, search, verify, supersede, status, export -> import.
	code, out1, errOut := execCLI("", "record", "--kind", "pitfall", "--summary", "Race condition in watcher close", "--paths", "core/**", "--json")
	if code != 0 {
		t.Fatalf("record 1 failed: %s", errOut)
	}
	var r1 service.RecordResult
	_ = json.Unmarshal([]byte(out1), &r1)

	code, out2, errOut := execCLI("", "record", "--kind", "invariant", "--summary", "Close watcher before closing SQLite handle", "--paths", "core/**", "--json")
	if code != 0 {
		t.Fatalf("record 2 failed: %s", errOut)
	}
	var r2 service.RecordResult
	_ = json.Unmarshal([]byte(out2), &r2)

	code, searchOut, errOut := execCLI("", "search", "SQLite", "handle")
	if code != 0 || !strings.Contains(searchOut, "Close watcher") {
		t.Fatalf("search failed (%d): out=%q err=%q", code, searchOut, errOut)
	}

	if code, verOut, errOut := execCLI("", "verify", r2.Record.ID); code != 0 || !strings.Contains(verOut, "Verified") {
		t.Fatalf("verify failed (%d): out=%q err=%q", code, verOut, errOut)
	}

	if code, supOut, errOut := execCLI("", "supersede", r1.Record.ID, r2.Record.ID); code != 0 || !strings.Contains(supOut, "superseded") {
		t.Fatalf("supersede failed (%d): out=%q err=%q", code, supOut, errOut)
	}

	if code, stOut, errOut := execCLI("", "status", "--json"); code != 0 || !strings.Contains(stOut, `"superseded": 1`) {
		t.Fatalf("status failed (%d): out=%q err=%q", code, stOut, errOut)
	}

	// Export from repo and import into a second isolated DB via stdin.
	code, exported, errOut := execCLI("", "export")
	if code != 0 {
		t.Fatalf("export failed: %s", errOut)
	}
	secondDB := t.TempDir() + "/imported.db"
	var impOut, impErr bytes.Buffer
	impCode := Run(ctx, []string{"--repo", repo, "--db", secondDB, "import", "--json"}, strings.NewReader(exported), &impOut, &impErr)
	if impCode != 0 || !strings.Contains(impOut.String(), `"imported": 2`) {
		t.Fatalf("import failed (%d): out=%q err=%q", impCode, impOut.String(), impErr.String())
	}
}
