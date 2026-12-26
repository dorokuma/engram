package cli

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
