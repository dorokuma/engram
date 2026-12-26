package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dorokuma/engram/internal/service"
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
