package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPResourcesPromptsAndV2Actions(t *testing.T) {
	ctx := context.Background()
	repo := initRepo(t)

	srv := NewServer(Config{DefaultWorkDir: repo})
	t1, t2 := mcp.NewInMemoryTransports()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSess.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-v2-client", Version: "0.2"}, nil)
	sess, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	// 1. Verify exactly 1 tool, 3 resources, and 2 prompts.
	tools, err := sess.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || len(tools.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %+v err=%v", tools, err)
	}
	resources, err := sess.ListResources(ctx, &mcp.ListResourcesParams{})
	if err != nil || len(resources.Resources) != 3 {
		t.Fatalf("expected 3 resources, got %+v err=%v", resources, err)
	}
	prompts, err := sess.ListPrompts(ctx, &mcp.ListPromptsParams{})
	if err != nil || len(prompts.Prompts) != 2 {
		t.Fatalf("expected 2 prompts, got %+v err=%v", prompts, err)
	}

	// 2. Record two memories, link them, test prime, index recall, timeline, batch_get, graph, check_diff, consolidate, doctor.
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "engram", Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%v) transport error: %v", args["action"], err)
		}
		if res.IsError {
			t.Fatalf("CallTool(%v) returned IsError: %s", args["action"], extractText(res))
		}
		return res
	}

	r1 := call(map[string]any{
		"action": "record", "kind": "invariant",
		"summary": "All HTTP handlers must enforce context deadlines",
		"detail":  "Unbounded downstream calls exhaust worker goroutines under outage",
		"paths":   []string{"internal/api/**"},
	})
	id1 := extractMemID(extractText(r1))

	r2 := call(map[string]any{
		"action": "record", "kind": "pitfall",
		"summary": "Never reuse request context in background cleanup goroutines",
		"paths":   []string{"internal/api/handler.go"},
	})
	id2 := extractMemID(extractText(r2))

	call(map[string]any{"action": "link", "from_id": id2, "relation": "relates_to", "to_id": id1, "note": "context lifecycle"})

	primeRes := call(map[string]any{"action": "prime", "max_tokens": 450})
	if !strings.Contains(extractText(primeRes), "Engram Living Memory Briefing") {
		t.Fatalf("unexpected prime output: %s", extractText(primeRes))
	}

	idxRes := call(map[string]any{"action": "recall", "paths": []string{"internal/api/handler.go"}, "detail_level": "index"})
	if !strings.Contains(extractText(idxRes), "[index]") {
		t.Fatalf("expected [index] progressive disclosure output: %s", extractText(idxRes))
	}

	tlRes := call(map[string]any{"action": "timeline", "anchor_id": id1, "before": 2, "after": 2})
	if !strings.Contains(extractText(tlRes), id2) {
		t.Fatalf("expected timeline to include %s: %s", id2, extractText(tlRes))
	}

	bgRes := call(map[string]any{"action": "batch_get", "ids": []string{id1, id2}})
	if !strings.Contains(extractText(bgRes), "Unbounded downstream") || !strings.Contains(extractText(bgRes), "relates_to") {
		t.Fatalf("expected batch_get full detail + edge: %s", extractText(bgRes))
	}

	graphRes := call(map[string]any{"action": "graph", "id": id1, "depth": 2})
	if !strings.Contains(extractText(graphRes), id2) {
		t.Fatalf("expected graph neighborhood to include %s: %s", id2, extractText(graphRes))
	}

	call(map[string]any{"action": "check_diff"})
	call(map[string]any{"action": "consolidate", "apply": false})
	docRes := call(map[string]any{"action": "doctor", "fix": true})
	if !strings.Contains(extractText(docRes), `"healthy": true`) {
		t.Fatalf("expected doctor healthy=true: %s", extractText(docRes))
	}

	// 3. Read all 3 MCP resources and both MCP prompts!
	for _, uri := range []string{"engram://prime", "engram://status", "engram://audit"} {
		rr, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err != nil || len(rr.Contents) != 1 || strings.TrimSpace(rr.Contents[0].Text) == "" {
			t.Fatalf("ReadResource(%s) failed: rr=%+v err=%v", uri, rr, err)
		}
	}
	for _, pname := range []string{"review-diff", "capture-learning"} {
		pr, err := sess.GetPrompt(ctx, &mcp.GetPromptParams{Name: pname})
		if err != nil || len(pr.Messages) == 0 {
			t.Fatalf("GetPrompt(%s) failed: pr=%+v err=%v", pname, pr, err)
		}
	}
}
