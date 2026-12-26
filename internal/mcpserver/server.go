package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
)

const (
	Version           = "0.1.0"
	maxArgUnwrapDepth = 3
)

const serverInstructions = `Engram is a Git-native living memory engine for coding agents.
Use the single tool 'engram' with action= to recall or persist high-signal codebase knowledge anchored to Git commits and file paths.
Workflow:
1. Before editing an unfamiliar module or debugging a tricky area, call engram(action="recall", paths=[...]) or engram(action="recall", query="...").
2. After resolving a subtle bug, hitting a dead end on a feature branch, or making a non-obvious architectural decision, call engram(action="record", kind="pitfall|decision|invariant|dead_end", summary=..., detail=..., paths=[...]).
3. Never store raw API keys, tokens, passwords, or private keys — the secret firewall will reject them.
4. Use engram(action="audit") periodically to detect stale memories whose anchored files have heavily changed.`

// Args defines the unified parameter contract for the single 'engram' MCP tool.
type Args struct {
	Action               string   `json:"action" jsonschema:"Operation to run: recall, record, audit, verify, list, get, supersede, archive, sync_push, sync_pull"`
	ProjectPath          string   `json:"project_path,omitempty" jsonschema:"Optional absolute path inside a Git repository or worktree. Defaults to the server startup directory."`
	Kind                 string   `json:"kind,omitempty" jsonschema:"Memory kind: decision, pitfall, invariant, or dead_end"`
	Status               string   `json:"status,omitempty" jsonschema:"Filter status for list: active, superseded, archived"`
	Summary              string   `json:"summary,omitempty" jsonschema:"Concise 1-line engineering fact (required for record)"`
	Detail               string   `json:"detail,omitempty" jsonschema:"Supporting rationale, root cause, or rule detail"`
	Paths                []string `json:"paths,omitempty" jsonschema:"Repo-relative file paths or globs (e.g. internal/store/**)"`
	Symbols              []string `json:"symbols,omitempty" jsonschema:"Optional symbol names anchored by this memory"`
	Tags                 []string `json:"tags,omitempty" jsonschema:"Optional short tags"`
	Query                string   `json:"query,omitempty" jsonschema:"Search text for recall"`
	Branch               string   `json:"branch,omitempty" jsonschema:"Optional branch filter for list"`
	ID                   string   `json:"id,omitempty" jsonschema:"Target memory ID (for get, supersede, archive)"`
	NewID                string   `json:"new_id,omitempty" jsonschema:"Replacement memory ID (for supersede)"`
	SupersedesID         string   `json:"supersedes_id,omitempty" jsonschema:"Existing memory ID to mark superseded when recording a replacement"`
	MaxTokens            int      `json:"max_tokens,omitempty" jsonschema:"Maximum token budget for recall output (default 1200)"`
	Limit                int      `json:"limit,omitempty" jsonschema:"Maximum number of records to return"`
	IncludeInactive      bool     `json:"include_inactive,omitempty" jsonschema:"Include superseded/archived records in recall"`
	ArchiveMergedDeadEnd bool     `json:"archive_merged_dead_ends,omitempty" jsonschema:"When auditing, automatically archive dead_end records from already-merged branches"`
	AllowRedact          bool     `json:"allow_redact,omitempty" jsonschema:"Allow redacting non-PEM credentials instead of rejecting"`
	Force                bool     `json:"force,omitempty" jsonschema:"Allow inserting even if an identical active record exists"`
}

// Config configures an Engram MCP server instance.
type Config struct {
	DefaultWorkDir string
	DBOverride     string
}

// NewServer builds an official MCP server exposing the single multiplexed 'engram' tool.
func NewServer(cfg Config) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "engram",
		Version: Version,
	}, &mcp.ServerOptions{
		Instructions: serverInstructions,
	})
	srv.AddReceivingMiddleware(argUnwrapMiddleware)

	mcp.AddTool(srv, &mcp.Tool{
		Name: "engram",
		Description: "Git-native living memory for coding agents (recall, record, audit, verify, list, get, supersede, archive, sync_push, sync_pull). " +
			"Call action=recall before editing sensitive areas; call action=record to save durable decisions, pitfalls, invariants, or branch dead_ends.",
	}, makeHandler(cfg))

	return srv
}

// RunStdio runs the MCP server over stdio until the client disconnects or ctx is cancelled.
func RunStdio(ctx context.Context, cfg Config) error {
	srv := NewServer(cfg)
	return srv.Run(ctx, &mcp.StdioTransport{})
}

func makeHandler(cfg Config) func(context.Context, *mcp.CallToolRequest, Args) (*mcp.CallToolResult, any, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args Args) (*mcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			return errResult("action is required (recall, record, audit, verify, list, get, supersede, archive, sync_push, sync_pull)"), nil, nil
		}

		workDir := cfg.DefaultWorkDir
		dbOverride := cfg.DBOverride
		if strings.TrimSpace(args.ProjectPath) != "" {
			workDir = strings.TrimSpace(args.ProjectPath)
			// Do not bleed a server-wide DB override into an explicitly requested alternate repo.
			if cfg.DefaultWorkDir != "" && workDir != cfg.DefaultWorkDir {
				dbOverride = ""
			}
		}

		svc, err := service.Open(ctx, workDir, dbOverride)
		if err != nil {
			return errResult(fmt.Sprintf("open engram repo: %v", err)), nil, nil
		}
		defer svc.Close()

		switch action {
		case "recall":
			out, err := svc.Recall(ctx, service.RecallInput{
				Paths:           args.Paths,
				Query:           args.Query,
				Kind:            memory.Kind(strings.TrimSpace(args.Kind)),
				MaxTokens:       args.MaxTokens,
				Limit:           args.Limit,
				IncludeInactive: args.IncludeInactive,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(service.FormatRecallMarkdown(out)), nil, nil

		case "record":
			res, err := svc.Record(ctx, service.RecordInput{
				Kind:         memory.Kind(strings.TrimSpace(args.Kind)),
				Summary:      args.Summary,
				Detail:       args.Detail,
				PathGlobs:    args.Paths,
				Symbols:      args.Symbols,
				Tags:         args.Tags,
				SupersedesID: args.SupersedesID,
				AllowRedact:  args.AllowRedact,
				Force:        args.Force,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Recorded %s [%s] anchored at %s (branch=%s, paths=%s).\n",
				res.Record.ID, res.Record.Kind, shortSHA(res.Record.CommitSHA),
				res.Record.BranchHint, strings.Join(res.Record.PathGlobs, ", "))
			if len(res.RedactedFindings) > 0 {
				fmt.Fprintf(&b, "Redacted %d credential pattern(s) before saving.\n", len(res.RedactedFindings))
			}
			return textResult(b.String()), nil, nil

		case "audit":
			rep, err := svc.Audit(ctx, args.ArchiveMergedDeadEnd)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(formatAuditMarkdown(rep)), nil, nil

		case "list":
			recs, err := svc.List(ctx, store.ListFilter{
				Kind:   memory.Kind(strings.TrimSpace(args.Kind)),
				Status: memory.Status(strings.TrimSpace(args.Status)),
				Branch: strings.TrimSpace(args.Branch),
				Limit:  args.Limit,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			if len(recs) == 0 {
				return textResult("No records found.\n"), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "## Engram Records (%d)\n\n", len(recs))
			for _, r := range recs {
				fmt.Fprintf(&b, "- [%s | %s | %s] %s (paths=[%s], commit=%s)\n",
					strings.ToUpper(string(r.Kind)), r.ID, r.Status, r.Summary,
					strings.Join(r.PathGlobs, ", "), shortSHA(r.CommitSHA))
			}
			return textResult(b.String()), nil, nil

		case "get":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=get"), nil, nil
			}
			rec, err := svc.Get(ctx, strings.TrimSpace(args.ID))
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			raw, _ := json.MarshalIndent(rec, "", "  ")
			return textResult(string(raw)), nil, nil

		case "supersede":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=supersede"), nil, nil
			}
			if err := svc.Supersede(ctx, strings.TrimSpace(args.ID), strings.TrimSpace(args.NewID)); err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Marked %s as superseded by %s.\n", args.ID, args.NewID)), nil, nil

		case "verify":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=verify"), nil, nil
			}
			rec, err := svc.Verify(ctx, strings.TrimSpace(args.ID))
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Verified %s and re-anchored to commit %s (branch=%s).\n",
				rec.ID, shortSHA(rec.CommitSHA), rec.BranchHint)), nil, nil

		case "archive":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=archive"), nil, nil
			}
			if err := svc.Archive(ctx, strings.TrimSpace(args.ID)); err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Archived %s.\n", args.ID)), nil, nil

		case "sync_push":
			n, err := svc.SyncNotesPush(ctx)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Synced %d redacted record(s) to refs/notes/engram on HEAD.\n", n)), nil, nil

		case "sync_pull":
			st, err := svc.SyncNotesPull(ctx, args.AllowRedact)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Pulled refs/notes/engram: imported=%d updated=%d skipped=%d rejected=%d.\n",
				st.Imported, st.Updated, st.Skipped, st.Rejected)), nil, nil

		default:
			return errResult(fmt.Sprintf("unknown action %q (supported: recall, record, audit, verify, list, get, supersede, archive, sync_push, sync_pull)", action)), nil, nil
		}
	}
}

func formatAuditMarkdown(rep service.AuditReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Audit (HEAD=%s)\n", shortSHA(rep.HeadSHA))
	fmt.Fprintf(&b, "Active: %d | Fresh: %d | Aging: %d | Stale: %d | Unknown: %d | Merged dead_ends: %d\n",
		rep.TotalActive, rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.MergedDeadEnds)
	if len(rep.AutoArchived) > 0 {
		fmt.Fprintf(&b, "Auto-archived merged dead_ends: %s\n", strings.Join(rep.AutoArchived, ", "))
	}
	for _, it := range rep.Items {
		if it.Drift.Level == memory.FreshnessStale || it.BranchMerged || it.Drift.Level == memory.FreshnessUnknown {
			fmt.Fprintf(&b, "- [%s | %s | %s] %s (%s)\n",
				strings.ToUpper(string(it.Record.Kind)), it.Record.ID, it.Drift.Level, it.Record.Summary, it.Drift.Note)
		}
	}
	return b.String()
}

func textResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: s},
		},
	}
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{
			&mcp.TextContent{Text: "error: " + msg},
		},
	}
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

// argUnwrapMiddleware unwraps JSON-stringified params.arguments sent by quirky MCP hosts.
func argUnwrapMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method == "tools/call" {
			if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
				if unwrapped, depth := unwrapArgString(p.Arguments); depth > 0 {
					p.Arguments = unwrapped
				}
			}
		}
		return next(ctx, method, req)
	}
}

func unwrapArgString(raw json.RawMessage) (json.RawMessage, int) {
	cur := raw
	depth := 0
	for depth < maxArgUnwrapDepth {
		var s string
		if err := json.Unmarshal(cur, &s); err != nil {
			break
		}
		inner := strings.TrimSpace(s)
		if !json.Valid([]byte(inner)) {
			break
		}
		cur = json.RawMessage(inner)
		depth++
	}
	return cur, depth
}
