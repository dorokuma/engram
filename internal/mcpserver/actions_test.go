package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPAllActionsAndMultiRepoIsolation(t *testing.T) {
	ctx := context.Background()
	repoA := initRepo(t)
	repoB := initRepo(t)

	srv := NewServer(Config{DefaultWorkDir: repoA})
	t1, t2 := mcp.NewInMemoryTransports()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSess.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-actions", Version: "0.1"}, nil)
	sess, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "engram", Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%v) transport error: %v", args["action"], err)
		}
		return res
	}

	// Missing/unknown action returns IsError.
	if !call(map[string]any{"action": ""}).IsError {
		t.Fatal("expected empty action to error")
	}
	if !call(map[string]any{"action": "bogus"}).IsError {
		t.Fatal("expected unknown action to error")
	}

	// Record in repoA and repoB via project_path.
	resA := call(map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "RepoA exclusive invariant", "paths": []string{"internal/api/**"},
	})
	if resA.IsError {
		t.Fatalf("record repoA failed: %s", extractText(resA))
	}
	idA := extractMemID(extractText(resA))

	resB := call(map[string]any{
		"action": "record", "project_path": repoB, "kind": "decision",
		"summary": "RepoB exclusive decision", "paths": []string{"internal/api/**"},
	})
	if resB.IsError {
		t.Fatalf("record repoB failed: %s", extractText(resB))
	}

	// Verify repoB recall does NOT see repoA memory.
	recallB := call(map[string]any{"action": "recall", "project_path": repoB, "paths": []string{"internal/api/handler.go"}})
	txtB := extractText(recallB)
	if !strings.Contains(txtB, "RepoB exclusive") || strings.Contains(txtB, "RepoA exclusive") {
		t.Fatalf("multi-repo isolation broken: %s", txtB)
	}

	// list, get, verify, supersede, sync_push, sync_pull, archive on repoA.
	if listRes := call(map[string]any{"action": "list"}); listRes.IsError || !strings.Contains(extractText(listRes), idA) {
		t.Fatalf("list failed: %s", extractText(listRes))
	}
	if getRes := call(map[string]any{"action": "get", "id": idA}); getRes.IsError || !strings.Contains(extractText(getRes), "RepoA exclusive") {
		t.Fatalf("get failed: %s", extractText(getRes))
	}
	if verRes := call(map[string]any{"action": "verify", "id": idA}); verRes.IsError || !strings.Contains(extractText(verRes), "Verified") {
		t.Fatalf("verify failed: %s", extractText(verRes))
	}
	resA2 := call(map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "RepoA replacement invariant", "paths": []string{"internal/api/**"},
	})
	idA2 := extractMemID(extractText(resA2))

	if supRes := call(map[string]any{"action": "supersede", "id": idA, "new_id": idA2}); supRes.IsError {
		t.Fatalf("supersede failed: %s", extractText(supRes))
	}
	if pushRes := call(map[string]any{"action": "sync_push"}); pushRes.IsError {
		t.Fatalf("sync_push failed: %s", extractText(pushRes))
	}
	if pullRes := call(map[string]any{"action": "sync_pull"}); pullRes.IsError || !strings.Contains(extractText(pullRes), "Pulled") {
		t.Fatalf("sync_pull failed: %s", extractText(pullRes))
	}
	if archRes := call(map[string]any{"action": "archive", "id": idA2}); archRes.IsError {
		t.Fatalf("archive failed: %s", extractText(archRes))
	}
}

func extractMemID(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "mem_") {
			return strings.TrimRight(f, ".,:;)")
		}
	}
	return ""
}
