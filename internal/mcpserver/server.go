package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
	"github.com/dorokuma/engram/internal/version"
)

const maxArgUnwrapDepth = 3

const serverInstructions = `Engram is a Git-native bi-temporal living memory & architectural guard for coding agents.
Use the single tool 'engram' with action= and progressive disclosure to minimize context token usage:
1. Session start: call engram(action="prime") or read resource engram://prime for a compact index briefing.
2. Targeted retrieval (3-step progressive disclosure):
   - engram(action="recall", paths=[...], query="...", detail_level="index")
   - engram(action="timeline", anchor_id="mem_...") for chronological context around a finding
   - engram(action="batch_get", ids=["mem_..."]) to hydrate full details + graph edges for shortlisted IDs.
3. Pre-commit / PR review: call engram(action="check_diff", staged=true) to verify active invariants & pitfalls.
4. Capturing knowledge: call engram(action="record", kind="decision|pitfall|invariant|dead_end", summary=..., detail=..., paths=[...], symbols=[...]). Watch for conflict hints and use supersede/link to maintain a clean bi-temporal graph.
5. Never store raw credentials or private keys — the secret firewall rejects them.`

// readOnlyServerInstructions is the Instructions payload for Config{ReadOnly: true}. It declares
// the read-only role up front and never tells the agent to call a write action such as record.
const readOnlyServerInstructions = `Engram is a Git-native bi-temporal living memory & architectural guard running in READ-ONLY mode: it serves existing memories and never creates or mutates the store.
Allowed actions only: prime, recall, timeline, batch_get, graph, check_diff, list, get, audit, consolidate, doctor.
Every write action is refused, and the mutating flags archive_merged_dead_ends, apply, and fix are rejected. To capture new memories, connect a writable Engram server.
1. Session start: call engram(action="prime") or read resource engram://prime for a compact index briefing.
2. Targeted retrieval (3-step progressive disclosure):
   - engram(action="recall", paths=[...], query="...", detail_level="index")
   - engram(action="timeline", anchor_id="mem_...") for chronological context around a finding
   - engram(action="batch_get", ids=["mem_..."]) to hydrate full details + graph edges for shortlisted IDs.
3. Pre-commit / PR review: call engram(action="check_diff", staged=true) to verify active invariants & pitfalls.
4. Never store raw credentials or private keys — the secret firewall rejects them.`

// toolDescription is the multiplexed tool Description for a writable server; readOnlyToolDescription
// is the read-only variant that advertises only the allowed actions and the rejected write flags.
const toolDescription = "Git-native bi-temporal living memory & diff guard (single multiplexed entry). " +
	"Actions: prime, recall(paths|symbols|query|detail_level=index|summary|full|as_of), timeline(anchor_id), " +
	"batch_get(ids), record(kind,summary,paths,symbols), link(from_id,relation,to_id), graph(id), " +
	"check_diff(staged|base_ref), audit, verify(id), consolidate(apply), doctor(fix), list, get, supersede, archive, sync_push, sync_pull."

const readOnlyToolDescription = "Git-native bi-temporal living memory & diff guard (single multiplexed entry) in READ-ONLY mode. " +
	"Allowed actions: prime, recall(paths|symbols|query|detail_level=index|summary|full|as_of), timeline(anchor_id), " +
	"batch_get(ids), graph(id), check_diff(staged|base_ref), list, get, audit, consolidate, doctor. " +
	"Every write action is rejected, as are the write flags archive_merged_dead_ends, apply, and fix; the store is never created or mutated."

// Args defines the unified parameter contract for the single multiplexed 'engram' MCP tool.
type Args struct {
	Action               string   `json:"action" jsonschema:"Operation: prime, recall, timeline, batch_get, record, link, graph, check_diff, audit, verify, consolidate, doctor, list, get, supersede, archive, sync_push, sync_pull"`
	ProjectPath          string   `json:"project_path,omitempty" jsonschema:"Optional absolute path inside a Git repository or worktree. Defaults to server startup directory. Required when connected via a multi-repo MCP hub (pass the target repo or .wt worktree absolute path)."`
	Kind                 string   `json:"kind,omitempty" jsonschema:"Memory kind: decision, pitfall, invariant, or dead_end"`
	Status               string   `json:"status,omitempty" jsonschema:"Filter status for list: active, superseded, archived, or all"`
	DetailLevel          string   `json:"detail_level,omitempty" jsonschema:"Progressive disclosure tier for recall: index, summary (default), or full"`
	Summary              string   `json:"summary,omitempty" jsonschema:"Concise 1-line engineering fact (required for record)"`
	Detail               string   `json:"detail,omitempty" jsonschema:"Supporting rationale, root cause, or rule detail"`
	Paths                []string `json:"paths,omitempty" jsonschema:"Repo-relative file paths or globs (e.g. internal/store/**)"`
	Symbols              []string `json:"symbols,omitempty" jsonschema:"Optional code symbol names anchored by this memory or targeted in recall"`
	Tags                 []string `json:"tags,omitempty" jsonschema:"Optional short tags"`
	Query                string   `json:"query,omitempty" jsonschema:"Free-text or semantic query for 4-channel RRF recall"`
	Branch               string   `json:"branch,omitempty" jsonschema:"Optional branch filter for list or timeline"`
	ID                   string   `json:"id,omitempty" jsonschema:"Target memory ID (for get, verify, graph, supersede, archive)"`
	IDs                  []string `json:"ids,omitempty" jsonschema:"Shortlisted memory IDs for batch_get"`
	NewID                string   `json:"new_id,omitempty" jsonschema:"Replacement memory ID (for supersede)"`
	FromID               string   `json:"from_id,omitempty" jsonschema:"Source memory ID for action=link"`
	ToID                 string   `json:"to_id,omitempty" jsonschema:"Target memory ID for action=link"`
	Relation             string   `json:"relation,omitempty" jsonschema:"Directed edge relation for link: supersedes, relates_to, depends_on, contradicts, derived_from"`
	Note                 string   `json:"note,omitempty" jsonschema:"Optional annotation for link edge"`
	AnchorID             string   `json:"anchor_id,omitempty" jsonschema:"Center record ID for action=timeline"`
	Before               int      `json:"before,omitempty" jsonschema:"Records before anchor_id in timeline (default 3)"`
	After                int      `json:"after,omitempty" jsonschema:"Records after anchor_id in timeline (default 3)"`
	Depth                int      `json:"depth,omitempty" jsonschema:"Graph traversal hop depth (1..3, default 2)"`
	AsOf                 string   `json:"as_of,omitempty" jsonschema:"Bi-temporal point-in-time RFC3339 or YYYY-MM-DD timestamp for historical recall"`
	Since                string   `json:"since,omitempty" jsonschema:"Timeline lower bound RFC3339 or YYYY-MM-DD"`
	Until                string   `json:"until,omitempty" jsonschema:"Timeline upper bound RFC3339 or YYYY-MM-DD"`
	Staged               bool     `json:"staged,omitempty" jsonschema:"Inspect staged git diff in check_diff"`
	BaseRef              string   `json:"base_ref,omitempty" jsonschema:"Compare base_ref...HEAD in check_diff (e.g. main)"`
	SupersedesID         string   `json:"supersedes_id,omitempty" jsonschema:"Existing memory ID to mark superseded when recording a replacement"`
	Confidence           float64  `json:"confidence,omitempty" jsonschema:"Optional initial confidence in (0, 1]"`
	MaxTokens            int      `json:"max_tokens,omitempty" jsonschema:"Maximum token budget for recall/prime/check_diff output"`
	Limit                int      `json:"limit,omitempty" jsonschema:"Maximum number of records to return"`
	IncludeInactive      bool     `json:"include_inactive,omitempty" jsonschema:"Include superseded/archived records in recall"`
	NoGraph              bool     `json:"no_graph,omitempty" jsonschema:"Disable 1-hop graph neighbor boost during recall"`
	ArchiveMergedDeadEnd bool     `json:"archive_merged_dead_ends,omitempty" jsonschema:"When auditing, automatically archive dead_end records from merged branches"`
	Apply                bool     `json:"apply,omitempty" jsonschema:"Apply safe hygiene actions during action=consolidate"`
	Fix                  bool     `json:"fix,omitempty" jsonschema:"Auto-repair permissions, FTS5 parity, orphan edges, and vectors in action=doctor"`
	Ledger               bool     `json:"ledger,omitempty" jsonschema:"Sync via repo-tracked .engram/ledger.jsonl instead of refs/notes/engram"`
	AllowRedact          bool     `json:"allow_redact,omitempty" jsonschema:"Allow redacting non-PEM credentials instead of rejecting"`
	Force                bool     `json:"force,omitempty" jsonschema:"Allow inserting even if an identical active record exists"`
}

// Config configures an Engram MCP server instance.
type Config struct {
	DefaultWorkDir        string
	DBOverride            string
	RestrictToDefaultRepo bool
	// AllowedRoots lists absolute directories confining every resolved target repository:
	// both its WorktreeRoot and its Git CommonDir (plus any existing engram store path) must
	// stay inside at least one root. NewServer pins these roots once at startup (trimmed,
	// deduplicated, EvalSymlinks-resolved) so re-pointing a root symlink at runtime cannot
	// widen the sandbox.
	AllowedRoots []string
	// RequireProjectPath forbids a tool call that omits project_path from falling back to
	// DefaultWorkDir / os.Getwd(). It constrains tool calls only: MCP resources have no
	// project_path argument and are always bound to the boundary-checked DefaultWorkDir.
	RequireProjectPath bool
	// ReadOnly serves the strict read-only role: only read actions and non-mutating flags are
	// accepted, every store handle is opened with service.OpenReadOnly, and repository
	// resolution never writes <commonDir>/engram/repo_id. A --read-only server therefore
	// never chmods, migrates, or backfills vectors, and creates no store directory, database,
	// or repo_id. Its SQLite sidecar contract matches store.readOnlyQuery: a quiescent store
	// (no non-empty -wal and no -shm) opens with immutable=1 for strictly zero sidecar or
	// directory-entry effect, while a non-empty -wal or any -shm takes the plain mode=ro WAL
	// protocol (a crash-left non-empty -wal without -shm may rebuild -shm, and a non-writable
	// directory fails closed with an error).
	ReadOnly bool

	// normalized marks AllowedRoots as already pinned by normalizeConfig at startup.
	normalized bool
}

// normalizeConfig pins the allow-list once at startup: entries are trimmed, deduplicated, and
// resolved through EvalSymlinks, so a later re-point of a root symlink can never widen the
// sandbox of a long-lived server process.
func normalizeConfig(cfg Config) Config {
	cfg.DefaultWorkDir = strings.TrimSpace(cfg.DefaultWorkDir)
	cfg.DBOverride = strings.TrimSpace(cfg.DBOverride)
	cfg.AllowedRoots = canonicalAllowedRoots(cfg.AllowedRoots)
	cfg.normalized = true
	return cfg
}

// allowedRoots returns the canonical allow-list. Configs built by NewServer are pinned once at
// startup; raw Config values (e.g. tests calling the resolvers directly) are canonicalized on
// demand so both paths read one consistent list.
func (c Config) allowedRoots() []string {
	if c.normalized {
		return c.AllowedRoots
	}
	return canonicalAllowedRoots(c.AllowedRoots)
}

// forbidsGetwd reports whether the config must never implicitly fall back to the working
// directory of the (possibly long-lived, multi-repo) MCP server process.
func (c Config) forbidsGetwd() bool {
	return c.RequireProjectPath || c.RestrictToDefaultRepo ||
		(len(c.allowedRoots()) > 0 && strings.TrimSpace(c.DefaultWorkDir) == "")
}

// NewServer builds an official MCP server exposing the single multiplexed 'engram' tool,
// live MCP resources, and workflow prompts.
func NewServer(cfg Config) *mcp.Server {
	cfg = normalizeConfig(cfg)
	instructions := serverInstructions
	description := toolDescription
	if cfg.ReadOnly {
		instructions = readOnlyServerInstructions
		description = readOnlyToolDescription
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "engram",
		Version: version.Version,
	}, &mcp.ServerOptions{
		Instructions: instructions,
	})
	srv.AddReceivingMiddleware(argUnwrapMiddleware)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "engram",
		Description: description,
	}, makeHandler(cfg))

	registerResources(srv, cfg)
	registerPrompts(srv, cfg)

	return srv
}

// RunStdio runs the MCP server over stdio until the client disconnects or ctx is cancelled.
func RunStdio(ctx context.Context, cfg Config) error {
	srv := NewServer(cfg)
	return srv.Run(ctx, &mcp.StdioTransport{})
}

func openResourceService(ctx context.Context, cfg Config, uri string) (*service.Service, error) {
	// Multi-repo / strict modes without a pinned default repo must never fall back to
	// os.Getwd(): the hub process cwd is unrelated to the caller's worktree.
	//
	// Resources carry no project_path argument, so they are always bound to the
	// DefaultWorkDir validated here; RequireProjectPath governs tool calls only and never
	// relaxes this boundary.
	defaultWorkDir := strings.TrimSpace(cfg.DefaultWorkDir)
	if defaultWorkDir == "" && (cfg.RequireProjectPath || cfg.RestrictToDefaultRepo || len(cfg.allowedRoots()) > 0) {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	if defaultWorkDir != "" {
		// A boundary violation surfaces as ResourceNotFound so neither the outside store path
		// nor its records leak through the resource body or the error text.
		if err := checkDefaultRepoBoundary(ctx, cfg, canonicalDirPath(defaultWorkDir)); err != nil {
			return nil, mcp.ResourceNotFoundError(uri)
		}
	}
	svc, err := openStoreService(ctx, cfg, cfg.DefaultWorkDir, cfg.DBOverride)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		if isMissingRepoOrStoreErr(err) {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		return nil, err
	}
	return svc, nil
}

// openStoreService opens the store for a resolved repository. Under --read-only every handle
// must come from service.OpenReadOnly: service.Open would create the store directory/database,
// chmod it, run schema migrations, and backfill vectors.
func openStoreService(ctx context.Context, cfg Config, workDir, dbOverride string) (*service.Service, error) {
	if cfg.ReadOnly {
		return service.OpenReadOnly(ctx, workDir, dbOverride)
	}
	return service.Open(ctx, workDir, dbOverride)
}

// discoverRepo resolves Git topology with the non-mutating discovery path under --read-only, so
// merely resolving a project_path can never persist <commonDir>/engram/repo_id.
func discoverRepo(ctx context.Context, cfg Config, dir string) (gitctx.RepoInfo, error) {
	if cfg.ReadOnly {
		return gitctx.DiscoverReadOnly(ctx, dir)
	}
	return gitctx.Discover(ctx, dir)
}

func isMissingRepoOrStoreErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, store.ErrNotFound) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "not inside a git repository") ||
		strings.Contains(msg, "no such file or directory")
}

func registerResources(srv *mcp.Server, cfg Config) {
	srv.AddResource(&mcp.Resource{
		URI:         "engram://prime",
		Name:        "Engram Session Briefing",
		Description: "Compact progressive-disclosure index of active codebase invariants, pitfalls, and working-tree memories.",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		svc, err := openResourceService(ctx, cfg, req.Params.URI)
		if err != nil {
			return nil, err
		}
		defer svc.Close()
		out, err := svc.Prime(ctx, service.DefaultPrimeMaxTokens)
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "text/markdown",
				Text:     service.FormatPrimeMarkdown(out),
			}},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:         "engram://status",
		Name:        "Engram Repository Status",
		Description: "JSON status snapshot covering RepoID, worktree topology, active/stale counts, and embedder backend.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		svc, err := openResourceService(ctx, cfg, req.Params.URI)
		if err != nil {
			return nil, err
		}
		defer svc.Close()
		rep, err := svc.Audit(ctx, false)
		if err != nil {
			return nil, err
		}
		payload := map[string]any{
			"repo":             svc.Repo(),
			"db_path":          svc.DBPath(),
			"embedder":         svc.EmbedderName(),
			"active":           rep.TotalActive,
			"fresh":            rep.FreshCount,
			"aging":            rep.AgingCount,
			"stale":            rep.StaleCount,
			"unknown":          rep.UnknownCount,
			"symbol_drifts":    rep.SymbolDrifts,
			"merged_dead_ends": rep.MergedDeadEnds,
		}
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal status payload: %w", err)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "application/json",
				Text:     string(raw),
			}},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:         "engram://audit",
		Name:        "Engram Freshness & Symbol Drift Audit",
		Description: "Live Git churn and AST symbol drift report for all active memories.",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		svc, err := openResourceService(ctx, cfg, req.Params.URI)
		if err != nil {
			return nil, err
		}
		defer svc.Close()
		rep, err := svc.Audit(ctx, false)
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "text/markdown",
				Text:     formatAuditMarkdown(rep),
			}},
		}, nil
	})
}

func registerPrompts(srv *mcp.Server, cfg Config) {
	srv.AddPrompt(&mcp.Prompt{
		Name:        "review-diff",
		Description: "Audit the current Git diff against all active Engram invariants, pitfalls, and architectural decisions.",
		Arguments: []*mcp.PromptArgument{
			{Name: "base_ref", Description: "Optional base branch/ref (e.g. main); omit to inspect working tree / staged changes", Required: false},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		base := ""
		if req.Params != nil && req.Params.Arguments != nil {
			base = strings.TrimSpace(req.Params.Arguments["base_ref"])
		}
		step := `Call engram(action="check_diff")`
		if base != "" {
			step = fmt.Sprintf(`Call engram(action="check_diff", base_ref=%q)`, base)
		}
		return &mcp.GetPromptResult{
			Description: "Review code diff against Engram architectural invariants and pitfalls",
			Messages: []*mcp.PromptMessage{{
				Role: "user",
				Content: &mcp.TextContent{
					Text: step + " first, then inspect any governing INVARIANT and PITFALL items (hydrating full details via batch_get if needed) and verify whether the diff violates any rule or drifts anchored symbols.",
				},
			}},
		}, nil
	})

	if cfg.ReadOnly {
		return
	}

	srv.AddPrompt(&mcp.Prompt{
		Name:        "capture-learning",
		Description: "Distill high-signal engineering learnings from the current session into durable Git-anchored Engram memories.",
	}, func(_ context.Context, _ *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{
			Description: "Capture durable engineering memories from this session",
			Messages: []*mcp.PromptMessage{{
				Role: "user",
				Content: &mcp.TextContent{
					Text: "Review the architectural decisions, non-obvious bug pitfalls, module invariants, or branch dead_ends discovered during this task. For each high-signal item worth preserving across sessions, call engram(action=\"record\", kind=..., summary=..., detail=..., paths=[...], symbols=[...]). If conflict hints appear, resolve them with supersede or link. Never include credentials.",
				},
			}},
		}, nil
	})
}

func canonicalDirPath(dir string) string {
	clean := filepath.Clean(dir)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	}
	return clean
}

func canonicalAllowedRoots(roots []string) []string {
	out := make([]string, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	for _, r := range roots {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		resolved := canonicalDirPath(trimmed)
		if _, dup := seen[resolved]; dup {
			continue
		}
		seen[resolved] = struct{}{}
		out = append(out, resolved)
	}
	return out
}

// pathWithinRoot reports whether target lies inside root (or equals it) using strict
// path-separator boundaries, so "/a/bc" never matches root "/a/b".
func pathWithinRoot(root, target string) bool {
	if root == "" || target == "" {
		return false
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func withinAnyAllowedRoot(roots []string, target string) bool {
	for _, root := range roots {
		if pathWithinRoot(root, target) {
			return true
		}
	}
	return false
}

// RepoWithinAllowedRoots reports whether the discovered repository topology (both the worktree
// root and the Git CommonDir) stays inside at least one canonical allowed root. It is exported
// so the CLI can apply the identical predicate when validating --repo against --allowed-roots
// at startup.
func RepoWithinAllowedRoots(roots []string, info gitctx.RepoInfo) bool {
	if len(roots) == 0 || strings.TrimSpace(info.WorktreeRoot) == "" || strings.TrimSpace(info.CommonDir) == "" {
		return false
	}
	return withinAnyAllowedRoot(roots, canonicalDirPath(info.WorktreeRoot)) &&
		withinAnyAllowedRoot(roots, canonicalDirPath(info.CommonDir))
}

// checkAllowedRootsTarget enforces the allow-list boundary for a discovered repository: the
// worktree root and the Git CommonDir must both stay inside one allowed root, and any already
// existing <commonDir>/engram directory or SQLite store file must be a real (non-symlink) path
// that also resolves inside the allow-list. Without the store checks a symlinked
// <commonDir>/engram could still chmod/open a database located outside the sandbox.
func checkAllowedRootsTarget(roots []string, info gitctx.RepoInfo, label string) error {
	if len(roots) == 0 {
		return nil
	}
	if !RepoWithinAllowedRoots(roots, info) {
		return fmt.Errorf("%s escapes configured allowed roots", label)
	}
	for _, p := range []string{filepath.Join(info.CommonDir, "engram"), info.StorePath()} {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("%s escapes configured allowed roots", label)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s escapes configured allowed roots", label)
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil || !withinAnyAllowedRoot(roots, canonicalDirPath(real)) {
			return fmt.Errorf("%s escapes configured allowed roots", label)
		}
	}
	return nil
}

// checkDefaultRepoBoundary applies the explicit project_path boundary to the pinned default
// repository, so a tool call omitting project_path and every MCP resource (which has no
// project_path argument) stay confined to the same sandbox. It is a no-op in legacy mode
// where neither AllowedRoots nor RestrictToDefaultRepo is configured.
func checkDefaultRepoBoundary(ctx context.Context, cfg Config, defaultWorkDir string) error {
	allowedRoots := cfg.allowedRoots()
	if !cfg.RestrictToDefaultRepo && len(allowedRoots) == 0 {
		return nil
	}
	if strings.TrimSpace(defaultWorkDir) == "" {
		return errors.New("pinned default repository is not a valid git repository")
	}
	info, err := discoverRepo(ctx, cfg, strings.TrimSpace(defaultWorkDir))
	if err == nil && strings.TrimSpace(info.CommonDir) == "" {
		err = errors.New("git common dir could not be resolved")
	}
	if err != nil {
		if cfg.RestrictToDefaultRepo {
			return errors.New("pinned default repository is not a valid git repository")
		}
		return fmt.Errorf("default repository is not a valid git repository: %v", err)
	}
	return checkAllowedRootsTarget(allowedRoots, info, "default repository")
}

// resolveTargetRepo validates project_path, resolves canonical Git CommonDir identities,
// enforces RestrictToDefaultRepo / AllowedRoots when enabled, and isolates DBOverride strictly
// to the default repo. os.Getwd() is only consulted in legacy unconstrained mode.
func resolveTargetRepo(ctx context.Context, cfg Config, projectPath string) (workDir, dbOverride string, err error) {
	defaultWorkDir := strings.TrimSpace(cfg.DefaultWorkDir)
	if defaultWorkDir == "" && !cfg.forbidsGetwd() {
		wd, wdErr := os.Getwd()
		if wdErr != nil {
			return "", "", fmt.Errorf("resolve working directory: %w", wdErr)
		}
		defaultWorkDir = wd
	}
	if defaultWorkDir != "" {
		defaultWorkDir = canonicalDirPath(defaultWorkDir)
	}
	dbOverride = strings.TrimSpace(cfg.DBOverride)

	trimmedPP := strings.TrimSpace(projectPath)
	if trimmedPP == "" {
		if cfg.RequireProjectPath || defaultWorkDir == "" {
			return "", "", errors.New("project_path is required (pass an absolute Git repository or worktree path)")
		}
		// Omitting project_path must not widen the sandbox: the default repository goes
		// through the same AllowedRoots / RestrictToDefaultRepo checks as an explicit path.
		if err := checkDefaultRepoBoundary(ctx, cfg, defaultWorkDir); err != nil {
			return "", "", err
		}
		return defaultWorkDir, dbOverride, nil
	}
	if !filepath.IsAbs(trimmedPP) {
		return "", "", fmt.Errorf("project_path must be an absolute path, got %q", trimmedPP)
	}

	targetWorkDir := canonicalDirPath(trimmedPP)
	targetInfo, targetErr := discoverRepo(ctx, cfg, targetWorkDir)
	if targetErr != nil {
		return "", "", fmt.Errorf("open engram repo: %w", targetErr)
	}

	// Both the worktree root AND the Git CommonDir (plus any existing engram store path) must
	// stay inside the allow-list: a forged in-root .git file pointing at an outside gitdir or
	// a symlinked <commonDir>/engram would otherwise escape.
	if err := checkAllowedRootsTarget(cfg.allowedRoots(), targetInfo, fmt.Sprintf("project_path %q", trimmedPP)); err != nil {
		return "", "", err
	}

	defaultInfo, defaultErr := gitctx.RepoInfo{}, errors.New("no default repository configured")
	if defaultWorkDir != "" {
		defaultInfo, defaultErr = discoverRepo(ctx, cfg, defaultWorkDir)
	}
	if cfg.RestrictToDefaultRepo && (defaultErr != nil || defaultInfo.CommonDir == "") {
		return "", "", errors.New("pinned default repository is not a valid git repository")
	}
	sameRepo := defaultErr == nil && defaultInfo.CommonDir != "" && targetInfo.CommonDir == defaultInfo.CommonDir

	if cfg.RestrictToDefaultRepo && !sameRepo {
		return "", "", fmt.Errorf("project_path %q escapes pinned repository", trimmedPP)
	}
	if dbOverride != "" && !sameRepo {
		dbOverride = ""
	}
	return targetWorkDir, dbOverride, nil
}

func parseKind(raw string, required bool) (memory.Kind, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		if required {
			return "", errors.New("kind is required (must be decision, pitfall, invariant, or dead_end)")
		}
		return "", nil
	}
	k := memory.Kind(v)
	if !k.Valid() {
		return "", fmt.Errorf("invalid kind %q (must be decision, pitfall, invariant, or dead_end)", raw)
	}
	return k, nil
}

func parseStatus(raw string) (memory.Status, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || v == "all" {
		return "", nil
	}
	st := memory.Status(v)
	if !st.Valid() {
		return "", fmt.Errorf("invalid status %q (must be active, superseded, archived, or all)", raw)
	}
	return st, nil
}

func parseRelation(raw string) (memory.Relation, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", errors.New("relation is required (supersedes|relates_to|depends_on|contradicts|derived_from)")
	}
	rel := memory.Relation(v)
	if !rel.Valid() {
		return "", fmt.Errorf("invalid relation %q (must be supersedes, relates_to, depends_on, contradicts, or derived_from)", raw)
	}
	return rel, nil
}

// readOnlyActions is the strict allow-list of MCP actions served under --read-only. Every other
// action (record, link, verify, supersede, archive, sync_push, sync_pull, unknown) is refused
// before any repository resolution or store open happens.
var readOnlyActions = map[string]struct{}{
	"prime":       {},
	"recall":      {},
	"timeline":    {},
	"batch_get":   {},
	"graph":       {},
	"check_diff":  {},
	"list":        {},
	"get":         {},
	"audit":       {},
	"consolidate": {},
	"doctor":      {},
}

// enforceReadOnly rejects every write action and every mutating flag of an allowed action, so a
// --read-only server can never reach a code path that creates or mutates a store.
func enforceReadOnly(action string, args Args) error {
	if _, ok := readOnlyActions[action]; !ok {
		return fmt.Errorf("action %q is not available in read-only mode (allowed: prime, recall, timeline, batch_get, graph, check_diff, list, get, audit, consolidate, doctor)", action)
	}
	switch action {
	case "audit":
		if args.ArchiveMergedDeadEnd {
			return errors.New("action=audit rejects archive_merged_dead_ends=true in read-only mode")
		}
	case "consolidate":
		if args.Apply {
			return errors.New("action=consolidate rejects apply=true in read-only mode")
		}
	case "doctor":
		if args.Fix {
			return errors.New("action=doctor rejects fix=true in read-only mode")
		}
	}
	return nil
}

func makeHandler(cfg Config) func(context.Context, *mcp.CallToolRequest, Args) (*mcp.CallToolResult, any, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args Args) (*mcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			if cfg.ReadOnly {
				return errResult("action is required (prime, recall, timeline, batch_get, graph, check_diff, list, get, audit, consolidate, doctor)"), nil, nil
			}
			return errResult("action is required (prime, recall, timeline, batch_get, record, link, graph, check_diff, audit, verify, consolidate, doctor, list, get, supersede, archive, sync_push, sync_pull)"), nil, nil
		}
		if cfg.ReadOnly {
			if err := enforceReadOnly(action, args); err != nil {
				return errResult(err.Error()), nil, nil
			}
		}

		workDir, dbOverride, err := resolveTargetRepo(ctx, cfg, args.ProjectPath)
		if err != nil {
			return errResult(err.Error()), nil, nil
		}

		// Handle doctor via DoctorAt so fix=false never mutates permissions and corrupt DBs report cleanly.
		if action == "doctor" {
			rep, err := service.DoctorAt(ctx, workDir, dbOverride, args.Fix)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			raw, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				return errResult(fmt.Sprintf("marshal doctor report: %v", err)), nil, nil
			}
			return textResult(string(raw)), nil, nil
		}

		svc, err := openStoreService(ctx, cfg, workDir, dbOverride)
		if err != nil {
			if cfg.ReadOnly && errors.Is(err, os.ErrNotExist) {
				return errResult(fmt.Sprintf("read-only mode: engram store is not initialized for %s (read-only never creates directories, databases, or WAL sidecars; run a writable command such as `engram init` first): %v", workDir, err)), nil, nil
			}
			return errResult(fmt.Sprintf("open engram repo: %v", err)), nil, nil
		}
		defer svc.Close()

		switch action {
		case "prime":
			out, err := svc.Prime(ctx, args.MaxTokens)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(service.FormatPrimeMarkdown(out)), nil, nil

		case "recall":
			level, err := memory.NormalizeDetailLevel(args.DetailLevel)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			kind, err := parseKind(args.Kind, false)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			asOf, err := parseFlexibleTime(args.AsOf, true)
			if err != nil {
				return errResult("invalid as_of timestamp: " + err.Error()), nil, nil
			}
			out, err := svc.Recall(ctx, service.RecallInput{
				Paths:           args.Paths,
				Symbols:         args.Symbols,
				Query:           args.Query,
				Kind:            kind,
				DetailLevel:     level,
				AsOf:            asOf,
				MaxTokens:       args.MaxTokens,
				Limit:           args.Limit,
				IncludeInactive: args.IncludeInactive,
				NoGraph:         args.NoGraph,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(service.FormatRecallMarkdown(out)), nil, nil

		case "timeline":
			kind, err := parseKind(args.Kind, false)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			since, err := parseFlexibleTime(args.Since, false)
			if err != nil {
				return errResult("invalid since timestamp: " + err.Error()), nil, nil
			}
			until, err := parseFlexibleTime(args.Until, true)
			if err != nil {
				return errResult("invalid until timestamp: " + err.Error()), nil, nil
			}
			items, err := svc.Timeline(ctx, service.TimelineInput{
				AnchorID: args.AnchorID,
				Before:   args.Before,
				After:    args.After,
				Branch:   args.Branch,
				Kind:     kind,
				Since:    since,
				Until:    until,
				Limit:    args.Limit,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			if len(items) == 0 {
				return textResult("No timeline records found.\n"), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "## Engram Timeline (%d record(s))\n\n", len(items))
			for _, it := range items {
				marker := " "
				if it.Record.ID == strings.TrimSpace(args.AnchorID) {
					marker = "*"
				}
				fmt.Fprintf(&b, "%s %s | %s", marker, it.Record.CreatedAt.Format("2006-01-02 15:04"), service.FormatRecordCardAt(it, memory.DetailIndex))
			}
			return textResult(b.String()), nil, nil

		case "batch_get":
			if len(args.IDs) == 0 {
				return errResult("ids is required for action=batch_get"), nil, nil
			}
			items, err := svc.BatchGet(ctx, args.IDs)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			if len(items) == 0 {
				return textResult("No matching records found for provided ids.\n"), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "## Engram Hydrated Records (%d)\n\n", len(items))
			for _, it := range items {
				b.WriteString(service.FormatRecordCardAt(it, memory.DetailFull))
			}
			return textResult(b.String()), nil, nil

		case "record":
			kind, err := parseKind(args.Kind, true)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			res, err := svc.Record(ctx, service.RecordInput{
				Kind:         kind,
				Summary:      args.Summary,
				Detail:       args.Detail,
				PathGlobs:    args.Paths,
				Symbols:      args.Symbols,
				Tags:         args.Tags,
				SupersedesID: args.SupersedesID,
				Confidence:   args.Confidence,
				AllowRedact:  args.AllowRedact,
				Force:        args.Force,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Recorded %s [%s] anchored at %s (branch=%s, paths=%s",
				res.Record.ID, res.Record.Kind, shortSHA(res.Record.CommitSHA),
				res.Record.BranchHint, strings.Join(res.Record.PathGlobs, ", "))
			if len(res.Record.SymbolAnchors) > 0 {
				fmt.Fprintf(&b, ", ast_symbols=%d", len(res.Record.SymbolAnchors))
			}
			b.WriteString(").\n")
			if len(res.RedactedFindings) > 0 {
				fmt.Fprintf(&b, "Redacted %d credential pattern(s) before saving.\n", len(res.RedactedFindings))
			}
			if len(res.PotentialConflicts) > 0 {
				b.WriteString("\nPotential overlap / conflict hints:\n")
				for _, c := range res.PotentialConflicts {
					fmt.Fprintf(&b, "- %s [%s, sim=%.2f]: %s (%s)\n", c.ExistingID, c.Kind, c.Similarity, c.Summary, c.Suggestion)
				}
			}
			return textResult(b.String()), nil, nil

		case "link":
			rel, err := parseRelation(args.Relation)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			edge, err := svc.Link(ctx, args.FromID, rel, args.ToID, args.Note)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Linked %s --[%s]--> %s (edge=%s).\n", edge.FromID, edge.Relation, edge.ToID, edge.ID)), nil, nil

		case "graph":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=graph"), nil, nil
			}
			g, err := svc.Graph(ctx, args.ID, args.Depth)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "## Engram Graph (%s, depth=%d, nodes=%d, edges=%d)\n\n", g.RootID, g.Depth, len(g.Nodes), len(g.Edges))
			for _, n := range g.Nodes {
				fmt.Fprintf(&b, "- [%s | %s | %s] %s\n", strings.ToUpper(string(n.Kind)), n.ID, n.Status, n.Summary)
			}
			if len(g.Edges) > 0 {
				b.WriteString("\nEdges:\n")
				for _, e := range g.Edges {
					fmt.Fprintf(&b, "- %s --[%s]--> %s", e.FromID, e.Relation, e.ToID)
					if e.Note != "" {
						fmt.Fprintf(&b, " (%s)", e.Note)
					}
					b.WriteByte('\n')
				}
			}
			return textResult(b.String()), nil, nil

		case "check_diff":
			rep, err := svc.CheckDiff(ctx, service.CheckDiffInput{
				Staged:    args.Staged,
				BaseRef:   args.BaseRef,
				MaxTokens: args.MaxTokens,
			})
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(service.FormatCheckDiffMarkdown(rep)), nil, nil

		case "audit":
			rep, err := svc.Audit(ctx, args.ArchiveMergedDeadEnd)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(formatAuditMarkdown(rep)), nil, nil

		case "verify":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=verify"), nil, nil
			}
			rec, err := svc.Verify(ctx, strings.TrimSpace(args.ID))
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Verified %s and re-anchored to commit %s (branch=%s, ast_symbols=%d).\n",
				rec.ID, shortSHA(rec.CommitSHA), rec.BranchHint, len(rec.SymbolAnchors))), nil, nil

		case "consolidate":
			rep, err := svc.Consolidate(ctx, args.Apply)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			raw, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				return errResult(fmt.Sprintf("marshal consolidate report: %v", err)), nil, nil
			}
			return textResult(string(raw)), nil, nil

		case "list":
			kind, err := parseKind(args.Kind, false)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			status, err := parseStatus(args.Status)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			recs, err := svc.List(ctx, store.ListFilter{
				Kind:   kind,
				Status: status,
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
			raw, err := json.MarshalIndent(rec, "", "  ")
			if err != nil {
				return errResult(fmt.Sprintf("marshal record: %v", err)), nil, nil
			}
			return textResult(string(raw)), nil, nil

		case "supersede":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=supersede"), nil, nil
			}
			if err := svc.Supersede(ctx, strings.TrimSpace(args.ID), strings.TrimSpace(args.NewID)); err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Marked %s as superseded by %s.\n", args.ID, args.NewID)), nil, nil

		case "archive":
			if strings.TrimSpace(args.ID) == "" {
				return errResult("id is required for action=archive"), nil, nil
			}
			if err := svc.Archive(ctx, strings.TrimSpace(args.ID)); err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Archived %s.\n", args.ID)), nil, nil

		case "sync_push":
			if args.Ledger {
				n, lp, err := svc.SyncLedgerPush(ctx)
				if err != nil {
					return errResult(err.Error()), nil, nil
				}
				return textResult(fmt.Sprintf("Synced %d redacted record(s) to %s.\n", n, lp)), nil, nil
			}
			n, err := svc.SyncNotesPush(ctx)
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Synced %d redacted record(s) to refs/notes/engram on HEAD.\n", n)), nil, nil

		case "sync_pull":
			var st service.ImportStats
			var err error
			if args.Ledger {
				st, err = svc.SyncLedgerPull(ctx, args.AllowRedact)
			} else {
				st, err = svc.SyncNotesPull(ctx, args.AllowRedact)
			}
			if err != nil {
				return errResult(err.Error()), nil, nil
			}
			return textResult(fmt.Sprintf("Pulled sync ledger: imported=%d updated=%d edges=%d skipped=%d rejected=%d.\n",
				st.Imported, st.Updated, st.EdgesImported, st.Skipped, st.Rejected)), nil, nil

		default:
			return errResult(fmt.Sprintf("unknown action %q", action)), nil, nil
		}
	}
}

func formatAuditMarkdown(rep service.AuditReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Engram Audit (HEAD=%s)\n", shortSHA(rep.HeadSHA))
	fmt.Fprintf(&b, "Active: %d | Fresh: %d | Aging: %d | Stale: %d | Unknown: %d | Symbol drifts: %d | Merged dead_ends: %d\n",
		rep.TotalActive, rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.SymbolDrifts, rep.MergedDeadEnds)
	if len(rep.AutoArchived) > 0 {
		fmt.Fprintf(&b, "Auto-archived merged dead_ends: %s\n", strings.Join(rep.AutoArchived, ", "))
	}
	for _, it := range rep.Items {
		if it.Drift.Level == memory.FreshnessStale || it.BranchMerged || it.Drift.Level == memory.FreshnessUnknown || len(it.Drift.ChangedSignatures) > 0 {
			fmt.Fprintf(&b, "- [%s | %s | %s] %s (%s)\n",
				strings.ToUpper(string(it.Record.Kind)), it.Record.ID, it.Drift.Level, it.Record.Summary, it.Drift.Note)
		}
	}
	return b.String()
}

func parseFlexibleTime(raw string, endOfDay bool) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		t = t.UTC()
		if endOfDay {
			return t.Add(24*time.Hour - time.Nanosecond), nil
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("expected RFC3339 or YYYY-MM-DD, got %q", s)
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
	runes := []rune(sha)
	if len(runes) > 7 {
		return string(runes[:7])
	}
	return sha
}

// argUnwrapMiddleware unwraps JSON-stringified params.arguments objects sent by quirky MCP hosts.
func argUnwrapMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method == "tools/call" && req != nil {
			if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && p != nil {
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
	// Only unwrap when the resulting JSON value is a JSON object (`{...}`).
	if depth == 0 || len(cur) == 0 || cur[0] != '{' {
		return raw, 0
	}
	return cur, depth
}
