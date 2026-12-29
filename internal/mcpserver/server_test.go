package mcpserver

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dorokuma/engram/internal/version"
)

func initRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mcprepo")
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
	run("commit", "-m", "chore: initial api")
	return dir
}

func TestMCPServerEndToEnd(t *testing.T) {
	ctx := context.Background()
	repoDir := initRepo(t)

	srv := NewServer(Config{DefaultWorkDir: repoDir})
	t1, t2 := mcp.NewInMemoryTransports()

	srvSession, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer srvSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.1"}, nil)
	clientSession, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer clientSession.Close()

	// 1. Single-tool contract check.
	toolsRes, err := clientSession.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 1 || toolsRes.Tools[0].Name != "engram" {
		t.Fatalf("expected exactly 1 tool named 'engram', got %+v", toolsRes.Tools)
	}

	// 2. Record memory over MCP.
	recRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "engram",
		Arguments: map[string]any{
			"action":  "record",
			"kind":    "decision",
			"summary": "Use cursor pagination instead of offset for /events",
			"detail":  "Offset degrades linearly past 100k rows",
			"paths":   []string{"internal/api/**"},
			"tags":    []string{"pagination"},
		},
	})
	if err != nil || recRes.IsError {
		t.Fatalf("MCP record failed: err=%v res=%+v", err, recRes)
	}

	// 3. Secret firewall rejects credentials over MCP.
	badRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "engram",
		Arguments: map[string]any{
			"action":  "record",
			"kind":    "pitfall",
			"summary": "Leaked key " + "AKIA" + "IOSFODNN7EXAMPLE in logs",
			"paths":   []string{"internal/api/**"},
		},
	})
	if err != nil {
		t.Fatalf("MCP secret test transport error: %v", err)
	}
	if !badRes.IsError {
		t.Fatalf("expected secret firewall IsError=true, got %+v", badRes)
	}

	// 4. Recall memory over MCP.
	recallRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "engram",
		Arguments: map[string]any{
			"action": "recall",
			"paths":  []string{"internal/api/handler.go"},
			"query":  "pagination",
		},
	})
	if err != nil || recallRes.IsError {
		t.Fatalf("MCP recall failed: err=%v res=%+v", err, recallRes)
	}
	txt := extractText(recallRes)
	if !strings.Contains(txt, "cursor pagination") {
		t.Fatalf("expected recalled decision in text, got:\n%s", txt)
	}

	// 5. Audit & sync_push over MCP.
	auditRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "engram",
		Arguments: map[string]any{"action": "audit"},
	})
	if err != nil || auditRes.IsError || !strings.Contains(extractText(auditRes), "Fresh: 1") {
		t.Fatalf("MCP audit unexpected: err=%v res=%+v", err, auditRes)
	}

	pushRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "engram",
		Arguments: map[string]any{"action": "sync_push"},
	})
	if err != nil || pushRes.IsError || !strings.Contains(extractText(pushRes), "Synced 1") {
		t.Fatalf("MCP sync_push unexpected: err=%v res=%+v", err, pushRes)
	}
}

func TestMCPServerVersionReadsVersionVar(t *testing.T) {
	ctx := context.Background()
	repoDir := initRepo(t)

	// Mutate the global version var only around the assertions; initRepo runs
	// first so the global-state window stays minimal.
	prev := version.Version
	version.Version = "9.9.9-test"
	defer func() { version.Version = prev }()

	srv := NewServer(Config{DefaultWorkDir: repoDir})
	t1, t2 := mcp.NewInMemoryTransports()
	srvSession, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer srvSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "version-test-client", Version: "0.1"}, nil)
	clientSession, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer clientSession.Close()

	ir := clientSession.InitializeResult()
	if ir == nil || ir.ServerInfo == nil || ir.ServerInfo.Version != "9.9.9-test" {
		t.Fatalf("ServerInfo.Version = %+v, want 9.9.9-test", ir)
	}
}

func TestArgUnwrapString(t *testing.T) {
	wrapped := []byte(`"{\"action\":\"audit\"}"`)
	unwrapped, depth := unwrapArgString(wrapped)
	if depth != 1 || string(unwrapped) != `{"action":"audit"}` {
		t.Fatalf("unexpected unwrap result: depth=%d raw=%s", depth, string(unwrapped))
	}
}

func extractText(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}
