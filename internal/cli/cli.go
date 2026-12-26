package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dorokuma/engram/internal/mcpserver"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
)

const Version = "0.2.0"

// exitError carries a custom non-zero process exit code (e.g. strict diff guard).
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

// Run executes the engram CLI and returns a Unix exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	var globalRepo, globalDB string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-h", "--help":
			printUsage(stdout)
			return 0
		case "-V", "--version":
			fmt.Fprintf(stdout, "engram %s\n", Version)
			return 0
		case "--repo":
			if len(args) < 2 {
				fmt.Fprintln(stderr, "error: --repo requires a path")
				return 2
			}
			globalRepo = args[1]
			args = args[2:]
		case "--db":
			if len(args) < 2 {
				fmt.Fprintln(stderr, "error: --db requires a path")
				return 2
			}
			globalDB = args[1]
			args = args[2:]
		default:
			if strings.HasPrefix(args[0], "--repo=") {
				globalRepo = strings.TrimPrefix(args[0], "--repo=")
				args = args[1:]
			} else if strings.HasPrefix(args[0], "--db=") {
				globalDB = strings.TrimPrefix(args[0], "--db=")
				args = args[1:]
			} else {
				fmt.Fprintf(stderr, "error: unknown flag %q\n", args[0])
				printUsage(stderr)
				return 2
			}
		}
	}

	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	var err error
	switch sub {
	case "help":
		printUsage(stdout)
		return 0
	case "version":
		fmt.Fprintf(stdout, "engram %s\n", Version)
		return 0
	case "init":
		err = cmdInit(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "prime":
		err = cmdPrime(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "record":
		err = cmdRecord(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "recall":
		err = cmdRecall(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "search":
		err = cmdSearch(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "timeline":
		err = cmdTimeline(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "link":
		err = cmdLink(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "graph":
		err = cmdGraph(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "check-diff":
		err = cmdCheckDiff(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "status":
		err = cmdStatus(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "audit":
		err = cmdAudit(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "verify":
		err = cmdVerify(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "consolidate":
		err = cmdConsolidate(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "doctor":
		err = cmdDoctor(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "list":
		err = cmdList(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "show":
		err = cmdShow(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "supersede":
		err = cmdSupersede(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "archive":
		err = cmdArchive(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "export":
		err = cmdExport(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "import":
		err = cmdImport(ctx, globalRepo, globalDB, subArgs, stdin, stdout, stderr)
	case "sync":
		err = cmdSync(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "hook":
		err = cmdHook(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "mcp":
		err = cmdMCP(ctx, globalRepo, globalDB, subArgs, stderr)
	case "mcp-config":
		err = cmdMCPConfig(subArgs, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ee exitError
		if errors.As(err, &ee) {
			if ee.msg != "" {
				fmt.Fprintf(stderr, "%s\n", ee.msg)
			}
			return ee.code
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `engram %s — Git-native bi-temporal living memory & diff guard for coding agents

Usage:
  engram [--repo <dir>] [--db <path>] <command> [flags]

Core Memory Commands:
  init         Initialize or inspect the shared Git memory store
  prime        Emit a fast SessionStart/PreCompact progressive-disclosure briefing
  record       Save a Git & AST symbol-anchored decision, pitfall, invariant, or dead_end
  recall       4-channel RRF recall with --detail index|summary|full & --as-of time travel
  search       Shorthand for recall using positional keywords
  timeline     Chronological context window around an anchor ID or time range
  show         Hydrate full details, drift diagnostics, and graph edges for 1+ IDs
  list         List stored memories in this repository

Graph & Lifecycle Commands:
  link         Create a typed directed edge (supersedes|relates_to|depends_on|contradicts|derived_from)
  graph        Traverse connected memory graph around a record ID
  check-diff   PR / pre-commit guard: surface active invariants & pitfalls governing a diff
  audit        Inspect Git churn, AST symbol drift, and merged-branch dead_ends
  verify       Confirm a stale memory still holds and refresh commit + AST symbol anchors
  supersede    Mark an older memory superseded (non-destructive bi-temporal invalidation)
  archive      Archive an obsolete memory
  consolidate  Detect (and optionally clean up) merged dead_ends & near-duplicate memories

Sync, Hygiene & Agent Integration:
  sync         Dual Git sync: refs/notes/engram (default) or .engram/ledger.jsonl (--ledger)
  export       Export redacted JSONL ledger (records + edges)
  import       Import JSONL ledger idempotently through the secret firewall
  doctor       Audit SQLite integrity, permissions, FTS5/vector parity, and secrets (--fix)
  status       Repository identity, embedder, record counts, and health summary
  hook         Commit trailer extraction & non-invasive agent/git hook generators
  mcp          Start stdio MCP server (single tool + Resources + Prompts)
  mcp-config   Print ready-to-paste MCP server configuration JSON
  version      Print version
`, Version)
}

// parseInterspersed parses flags mixed freely before or after positional arguments (like git/gh).
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	cur := args
	for len(cur) > 0 {
		if err := fs.Parse(cur); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if rest[0] == "--" {
			pos = append(pos, rest[1:]...)
			break
		}
		pos = append(pos, rest[0])
		cur = rest[1:]
	}
	return pos, nil
}

func newFS(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseTimeFlag(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q (expected RFC3339 or YYYY-MM-DD)", s)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdInit(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("init", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	res, err := svc.Init(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "Engram initialized\n  RepoID:   %s\n  Worktree: %s (worktree=%v)\n  Branch:   %s\n  Embedder: %s\n  DB:       %s\n  Active:   %d\n",
		res.Repo.RepoID, res.Repo.WorktreeRoot, res.Repo.IsWorktree, res.Repo.Branch, res.Embedder, res.DBPath, res.ActiveRecords)
	return nil
}

func cmdPrime(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("prime", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	maxTokens := fs.Int("max-tokens", service.DefaultPrimeMaxTokens, "Maximum token budget")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	out, err := svc.Prime(ctx, *maxTokens)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, out)
	}
	fmt.Fprint(stdout, service.FormatPrimeMarkdown(out))
	return nil
}

func cmdRecord(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("record", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	kind := fs.String("kind", "", "Memory kind: decision|pitfall|invariant|dead_end")
	summary := fs.String("summary", "", "Concise 1-line summary")
	detail := fs.String("detail", "", "Optional rationale or root cause")
	pathsCSV := fs.String("paths", "", "Comma-separated repo-relative paths or globs (defaults to git modified files)")
	symbolsCSV := fs.String("symbols", "", "Comma-separated symbol names (auto-captured via AST/scanner)")
	tagsCSV := fs.String("tags", "", "Comma-separated tags")
	supersedes := fs.String("supersedes", "", "Mark existing memory ID as superseded")
	confidence := fs.Float64("confidence", 1.0, "Initial confidence in (0, 1]")
	allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
	force := fs.Bool("force", false, "Allow duplicate active summary+paths")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	res, err := svc.Record(ctx, service.RecordInput{
		Kind:         memory.Kind(strings.TrimSpace(*kind)),
		Summary:      *summary,
		Detail:       *detail,
		PathGlobs:    splitCSV(*pathsCSV),
		Symbols:      splitCSV(*symbolsCSV),
		Tags:         splitCSV(*tagsCSV),
		SupersedesID: *supersedes,
		Confidence:   *confidence,
		AllowRedact:  *allowRedact,
		Force:        *force,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "Recorded %s [%s] paths=[%s] branch=%s ast_symbols=%d\n",
		res.Record.ID, res.Record.Kind, strings.Join(res.Record.PathGlobs, ", "),
		res.Record.BranchHint, len(res.Record.SymbolAnchors))
	if len(res.RedactedFindings) > 0 {
		fmt.Fprintf(stdout, "Note: redacted %d credential match(es) before persisting.\n", len(res.RedactedFindings))
	}
	for _, c := range res.PotentialConflicts {
		fmt.Fprintf(stdout, "Conflict hint (%s, sim=%.2f): %s\n  -> %s\n", c.ExistingID, c.Similarity, c.Summary, c.Suggestion)
	}
	return nil
}

func cmdRecall(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("recall", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	pathsCSV := fs.String("paths", "", "Comma-separated target paths")
	symbolsCSV := fs.String("symbols", "", "Comma-separated target symbols")
	query := fs.String("query", "", "Free-text or semantic query")
	kind := fs.String("kind", "", "Filter by kind")
	detail := fs.String("detail", "summary", "Progressive disclosure tier: index|summary|full")
	asOfStr := fs.String("as-of", "", "Bi-temporal point-in-time timestamp (RFC3339 or YYYY-MM-DD)")
	maxTokens := fs.Int("max-tokens", service.DefaultMaxTokens, "Maximum token budget")
	limit := fs.Int("limit", 0, "Maximum records to return")
	includeAll := fs.Bool("all", false, "Include superseded and archived records")
	noGraph := fs.Bool("no-graph", false, "Disable 1-hop graph neighbor boost")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	level, err := memory.NormalizeDetailLevel(*detail)
	if err != nil {
		return err
	}
	asOf, err := parseTimeFlag(*asOfStr)
	if err != nil {
		return err
	}

	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	out, err := svc.Recall(ctx, service.RecallInput{
		Paths:           splitCSV(*pathsCSV),
		Symbols:         splitCSV(*symbolsCSV),
		Query:           *query,
		Kind:            memory.Kind(strings.TrimSpace(*kind)),
		DetailLevel:     level,
		AsOf:            asOf,
		MaxTokens:       *maxTokens,
		Limit:           *limit,
		IncludeInactive: *includeAll,
		NoGraph:         *noGraph,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, out)
	}
	fmt.Fprint(stdout, service.FormatRecallMarkdown(out))
	return nil
}

func cmdSearch(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("search", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	pathsCSV := fs.String("paths", "", "Comma-separated target paths")
	kind := fs.String("kind", "", "Filter by kind")
	detail := fs.String("detail", "summary", "Progressive disclosure tier: index|summary|full")
	maxTokens := fs.Int("max-tokens", service.DefaultMaxTokens, "Maximum token budget")
	limit := fs.Int("limit", 0, "Maximum records to return")
	includeAll := fs.Bool("all", false, "Include superseded and archived records")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	query := strings.TrimSpace(strings.Join(pos, " "))
	if query == "" {
		return errors.New("usage: engram search <query> [flags]")
	}
	level, err := memory.NormalizeDetailLevel(*detail)
	if err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	out, err := svc.Recall(ctx, service.RecallInput{
		Paths:           splitCSV(*pathsCSV),
		Query:           query,
		Kind:            memory.Kind(strings.TrimSpace(*kind)),
		DetailLevel:     level,
		MaxTokens:       *maxTokens,
		Limit:           *limit,
		IncludeInactive: *includeAll,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, out)
	}
	fmt.Fprint(stdout, service.FormatRecallMarkdown(out))
	return nil
}

func cmdTimeline(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("timeline", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	anchor := fs.String("anchor", "", "Anchor record ID")
	before := fs.Int("before", 3, "Records before anchor")
	after := fs.Int("after", 3, "Records after anchor")
	branch := fs.String("branch", "", "Filter by branch")
	kind := fs.String("kind", "", "Filter by kind")
	sinceStr := fs.String("since", "", "Start timestamp (RFC3339 or YYYY-MM-DD)")
	untilStr := fs.String("until", "", "End timestamp (RFC3339 or YYYY-MM-DD)")
	limit := fs.Int("limit", 20, "Maximum records when no anchor is specified")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	since, err := parseTimeFlag(*sinceStr)
	if err != nil {
		return err
	}
	until, err := parseTimeFlag(*untilStr)
	if err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	items, err := svc.Timeline(ctx, service.TimelineInput{
		AnchorID: *anchor,
		Before:   *before,
		After:    *after,
		Branch:   *branch,
		Kind:     memory.Kind(strings.TrimSpace(*kind)),
		Since:    since,
		Until:    until,
		Limit:    *limit,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, items)
	}
	if len(items) == 0 {
		fmt.Fprintln(stdout, "No timeline records found.")
		return nil
	}
	for _, it := range items {
		mark := " "
		if it.Record.ID == strings.TrimSpace(*anchor) {
			mark = "*"
		}
		fmt.Fprintf(stdout, "%s %s | %s", mark, it.Record.CreatedAt.Format("2006-01-02 15:04"), service.FormatRecordCardAt(it, memory.DetailIndex))
	}
	return nil
}

func cmdLink(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("link", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	note := fs.String("note", "", "Optional rationale note for the edge")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New("usage: engram link <from-id> <supersedes|relates_to|depends_on|contradicts|derived_from> <to-id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	edge, err := svc.Link(ctx, pos[0], memory.Relation(strings.TrimSpace(pos[1])), pos[2], *note)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, edge)
	}
	fmt.Fprintf(stdout, "Linked %s --[%s]--> %s (%s)\n", edge.FromID, edge.Relation, edge.ToID, edge.ID)
	return nil
}

func cmdGraph(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("graph", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	depth := fs.Int("depth", 2, "Traversal hop depth (1..3)")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: engram graph <id> [--depth 2]")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	g, err := svc.Graph(ctx, pos[0], *depth)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, g)
	}
	fmt.Fprintf(stdout, "Graph around %s (depth=%d, nodes=%d, edges=%d)\n", g.RootID, g.Depth, len(g.Nodes), len(g.Edges))
	for _, n := range g.Nodes {
		fmt.Fprintf(stdout, "  node %-14s %-10s %-10s %s\n", n.ID, n.Kind, n.Status, n.Summary)
	}
	for _, e := range g.Edges {
		fmt.Fprintf(stdout, "  edge %s --[%s]--> %s", e.FromID, e.Relation, e.ToID)
		if e.Note != "" {
			fmt.Fprintf(stdout, " (%s)", e.Note)
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func cmdCheckDiff(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("check-diff", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	staged := fs.Bool("staged", false, "Inspect staged git diff")
	baseRef := fs.String("base", "", "Inspect diff against base ref (base...HEAD)")
	maxTokens := fs.Int("max-tokens", 2400, "Maximum token budget")
	strictInv := fs.Bool("strict-invariants", false, "Exit with code 3 when governing active invariants are matched")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rep, err := svc.CheckDiff(ctx, service.CheckDiffInput{
		Staged:    *staged,
		BaseRef:   *baseRef,
		MaxTokens: *maxTokens,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if err := writeJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		fmt.Fprint(stdout, service.FormatCheckDiffMarkdown(rep))
	}
	if *strictInv && len(rep.Invariants) > 0 {
		return exitError{code: 3, msg: fmt.Sprintf("check-diff: %d governing invariant(s) matched (strict mode)", len(rep.Invariants))}
	}
	return nil
}

func cmdStatus(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("status", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rep, err := svc.Audit(ctx, false)
	if err != nil {
		return err
	}
	allRecs, err := svc.List(ctx, store.ListFilter{})
	if err != nil {
		return err
	}
	superseded, archived := 0, 0
	for _, r := range allRecs {
		switch r.Status {
		case memory.StatusSuperseded:
			superseded++
		case memory.StatusArchived:
			archived++
		}
	}
	payload := map[string]any{
		"repo":             svc.Repo(),
		"db_path":          svc.DBPath(),
		"embedder":         svc.EmbedderName(),
		"total_records":    len(allRecs),
		"active":           rep.TotalActive,
		"superseded":       superseded,
		"archived":         archived,
		"fresh":            rep.FreshCount,
		"aging":            rep.AgingCount,
		"stale":            rep.StaleCount,
		"unknown":          rep.UnknownCount,
		"symbol_drifts":    rep.SymbolDrifts,
		"merged_dead_ends": rep.MergedDeadEnds,
	}
	if *asJSON {
		return writeJSON(stdout, payload)
	}
	info := svc.Repo()
	fmt.Fprintf(stdout, "Engram Status\n  RepoID:   %s\n  Worktree: %s (worktree=%v)\n  Branch:   %s (HEAD=%s)\n  Embedder: %s\n  DB:       %s\n  Records:  total=%d active=%d superseded=%d archived=%d\n  Health:   fresh=%d aging=%d stale=%d unknown=%d symbol_drifts=%d merged_dead_ends=%d\n",
		info.RepoID, info.WorktreeRoot, info.IsWorktree, info.Branch, info.HeadSHA, svc.EmbedderName(),
		svc.DBPath(), len(allRecs), rep.TotalActive, superseded, archived,
		rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.SymbolDrifts, rep.MergedDeadEnds)
	return nil
}

func cmdAudit(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("audit", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	archiveMerged := fs.Bool("archive-merged", false, "Automatically archive dead_end records from already-merged branches")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rep, err := svc.Audit(ctx, *archiveMerged)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "Engram Audit (active=%d fresh=%d aging=%d stale=%d unknown=%d symbol_drifts=%d merged_dead_ends=%d)\n",
		rep.TotalActive, rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.SymbolDrifts, rep.MergedDeadEnds)
	if len(rep.AutoArchived) > 0 {
		fmt.Fprintf(stdout, "Auto-archived merged dead_ends: %s\n", strings.Join(rep.AutoArchived, ", "))
	}
	for _, it := range rep.Items {
		fmt.Fprintf(stdout, "  %-14s %-10s %-8s %s", it.Record.ID, it.Record.Kind, it.Drift.Level, it.Record.Summary)
		if it.Drift.Note != "" {
			fmt.Fprintf(stdout, " (%s)", it.Drift.Note)
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func cmdVerify(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("verify", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: engram verify <id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rec, err := svc.Verify(ctx, pos[0])
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rec)
	}
	fmt.Fprintf(stdout, "Verified %s -> re-anchored at %s (branch=%s, ast_symbols=%d)\n",
		rec.ID, rec.CommitSHA, rec.BranchHint, len(rec.SymbolAnchors))
	return nil
}

func cmdConsolidate(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("consolidate", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	apply := fs.Bool("apply", false, "Archive merged dead_ends and supersede older near-duplicate records")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rep, err := svc.Consolidate(ctx, *apply)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "Engram Consolidate (applied=%v)\n  Merged dead_ends: %d\n  Near duplicates:  %d\n  Missing symbols:  %d\n  Archived:         %d\n  Superseded:       %d\n",
		rep.Applied, len(rep.MergedDeadEnds), len(rep.DuplicatePairs), len(rep.MissingSymbolIDs), rep.ArchivedCount, rep.SupersededCount)
	for _, dp := range rep.DuplicatePairs {
		fmt.Fprintf(stdout, "  dup %.2f: older=%s (%s) -> newer=%s (%s)\n", dp.Similarity, dp.OlderID, dp.OlderText, dp.NewerID, dp.NewerText)
	}
	return nil
}

func cmdDoctor(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("doctor", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	fix := fs.Bool("fix", false, "Auto-repair permissions, FTS5 index, orphan edges, and missing vectors")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rep, err := svc.Doctor(ctx, *fix)
	if err != nil {
		return err
	}
	if *asJSON {
		if err := writeJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Engram Doctor (healthy=%v, schema=v%s, embedder=%s)\n  SQLite integrity: %v (%s)\n  Permissions:      dir0700=%v file0600=%v\n  FTS5 parity:      %v (records=%d fts=%d)\n  Vectors:          indexed=%d missing=%d\n  Graph edges:      total=%d orphan=%d\n  Secrets flagged:  %d\n  Sync backends:    notes=%v ledger=%v\n",
			rep.Healthy, rep.Integrity.SchemaVersion, rep.Embedder,
			rep.Integrity.SQLiteIntegrityOK, rep.Integrity.IntegrityMessage,
			rep.Integrity.DirModeOK, rep.Integrity.FileModeOK,
			rep.Integrity.FTSInSync, rep.Integrity.RecordCount, rep.Integrity.FTSCount,
			rep.Integrity.VectorCount, rep.MissingVectors,
			rep.Integrity.EdgeCount, rep.Integrity.OrphanEdgeCount,
			len(rep.SecretFlaggedIDs), rep.NotesRefPresent, rep.LedgerFilePresent)
	}
	if !rep.Healthy {
		return exitError{code: 1, msg: "doctor found issues (re-run with --fix to repair index/permissions/vectors)"}
	}
	return nil
}

func cmdList(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("list", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	kind := fs.String("kind", "", "Filter by kind")
	status := fs.String("status", "active", "Filter by status: active|superseded|archived|all")
	branch := fs.String("branch", "", "Filter by branch")
	limit := fs.Int("limit", 0, "Limit number of records")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	stFilter := memory.Status(strings.TrimSpace(*status))
	if strings.EqualFold(*status, "all") {
		stFilter = ""
	}

	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	recs, err := svc.List(ctx, store.ListFilter{
		Kind:   memory.Kind(strings.TrimSpace(*kind)),
		Status: stFilter,
		Branch: strings.TrimSpace(*branch),
		Limit:  *limit,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, recs)
	}
	if len(recs) == 0 {
		fmt.Fprintln(stdout, "No records found.")
		return nil
	}
	for _, r := range recs {
		fmt.Fprintf(stdout, "%-14s %-10s %-10s %-24s %s\n",
			r.ID, r.Kind, r.Status, strings.Join(r.PathGlobs, ","), r.Summary)
	}
	return nil
}

func cmdShow(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("show", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errors.New("usage: engram show <id> [id2 ...]")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	if len(pos) == 1 {
		items, err := svc.BatchGet(ctx, []string{pos[0]})
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return store.ErrNotFound
		}
		if *asJSON {
			return writeJSON(stdout, items[0])
		}
		fmt.Fprint(stdout, service.FormatRecordCardAt(items[0], memory.DetailFull))
		return nil
	}

	items, err := svc.BatchGet(ctx, pos)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, items)
	}
	for _, it := range items {
		fmt.Fprint(stdout, service.FormatRecordCardAt(it, memory.DetailFull))
	}
	return nil
}

func cmdSupersede(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("supersede", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return errors.New("usage: engram supersede <old-id> [new-id]")
	}
	oldID := pos[0]
	newID := ""
	if len(pos) == 2 {
		newID = pos[1]
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	if err := svc.Supersede(ctx, oldID, newID); err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, map[string]string{"superseded": oldID, "by": newID})
	}
	fmt.Fprintf(stdout, "Marked %s as superseded (by=%s)\n", oldID, newID)
	return nil
}

func cmdArchive(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("archive", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: engram archive <id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	id := pos[0]
	if err := svc.Archive(ctx, id); err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, map[string]string{"archived": id})
	}
	fmt.Fprintf(stdout, "Archived %s\n", id)
	return nil
}

func cmdExport(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("export", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	outPath := fs.String("out", "", "Output file path (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	w := stdout
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	_, err = svc.ExportJSONL(ctx, w)
	return err
}

func cmdImport(ctx context.Context, repo, db string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFS("import", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	inPath := fs.String("in", "", "Input JSONL file path (default stdin)")
	allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	r := stdin
	if *inPath != "" {
		f, err := os.Open(*inPath)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	stats, err := svc.ImportJSONL(ctx, r, *allowRedact)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, stats)
	}
	fmt.Fprintf(stdout, "Import complete: imported=%d updated=%d edges=%d skipped=%d rejected=%d\n",
		stats.Imported, stats.Updated, stats.EdgesImported, stats.Skipped, stats.Rejected)
	return nil
}

func cmdSync(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: engram sync <push|pull> [--ledger] [flags]")
	}
	action := args[0]
	fs := newFS("sync "+action, stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	useLedger := fs.Bool("ledger", false, "Use repo-tracked .engram/ledger.jsonl instead of refs/notes/engram")
	allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials on pull")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	switch action {
	case "push":
		if *useLedger {
			n, lp, err := svc.SyncLedgerPush(ctx)
			if err != nil {
				return err
			}
			if *asJSON {
				return writeJSON(stdout, map[string]any{"pushed": n, "ledger_path": lp})
			}
			fmt.Fprintf(stdout, "Synced %d record(s) to %s\n", n, lp)
			return nil
		}
		n, err := svc.SyncNotesPush(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(stdout, map[string]any{"pushed": n, "ref": "refs/notes/engram"})
		}
		fmt.Fprintf(stdout, "Synced %d record(s) to refs/notes/engram on HEAD\n", n)
		return nil
	case "pull":
		var st service.ImportStats
		var err error
		if *useLedger {
			st, err = svc.SyncLedgerPull(ctx, *allowRedact)
		} else {
			st, err = svc.SyncNotesPull(ctx, *allowRedact)
		}
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(stdout, st)
		}
		fmt.Fprintf(stdout, "Pulled sync ledger: imported=%d updated=%d edges=%d skipped=%d rejected=%d\n",
			st.Imported, st.Updated, st.EdgesImported, st.Skipped, st.Rejected)
		return nil
	default:
		return fmt.Errorf("unknown sync action %q (expected push or pull)", action)
	}
}

func cmdHook(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: engram hook <extract|snippet|agent> [flags]")
	}
	action := args[0]
	switch action {
	case "snippet":
		fmt.Fprint(stdout, `# Non-invasive Git post-commit snippet (never overrides core.hooksPath):
if command -v engram >/dev/null 2>&1; then
  engram hook extract HEAD >/dev/null 2>&1 || true
fi

# Optional .gitattributes rule for zero-conflict .engram/ledger.jsonl merges:
# .engram/ledger.jsonl merge=union
`)
		return nil
	case "agent":
		if len(args) < 2 {
			return errors.New("usage: engram hook agent <claude|agy|cursor|codex|git>")
		}
		return printAgentHookSnippet(strings.ToLower(strings.TrimSpace(args[1])), stdout)
	case "extract":
		fs := newFS("hook extract", stderr)
		fs.StringVar(&repo, "repo", repo, "Git repository directory")
		fs.StringVar(&db, "db", db, "Override SQLite database path")
		allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
		asJSON := fs.Bool("json", false, "Output JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return err
		}
		ref := "HEAD"
		if len(pos) > 0 {
			ref = pos[0]
		}
		svc, err := service.Open(ctx, repo, db)
		if err != nil {
			return err
		}
		defer svc.Close()

		recs, err := svc.ExtractCommit(ctx, ref, *allowRedact)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(stdout, recs)
		}
		fmt.Fprintf(stdout, "Extracted %d memory record(s) from %s\n", len(recs), ref)
		return nil
	default:
		return fmt.Errorf("unknown hook action %q (expected extract, snippet, or agent)", action)
	}
}

func printAgentHookSnippet(target string, w io.Writer) error {
	switch target {
	case "claude":
		fmt.Fprint(w, `{
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "engram prime --max-tokens 450 2>/dev/null || true" }] }
    ],
    "PreCompact": [
      { "hooks": [{ "type": "command", "command": "engram prime --max-tokens 350 2>/dev/null || true" }] }
    ]
  }
}
`)
		return nil
	case "agy":
		fmt.Fprint(w, `# Antigravity (agy) integration:
# 1. Register MCP server via 'engram mcp-config' (single 'engram' tool + Resources + Prompts).
# 2. Optional SessionStart hook command:
#    engram prime --max-tokens 450 2>/dev/null || true
`)
		return nil
	case "cursor", "codex":
		fmt.Fprint(w, `## Engram Living Memory Rule (add to AGENTS.md / .cursor/rules)
- Before modifying sensitive modules, run `+"`engram recall --detail index`"+` or call MCP `+"`engram(action=\"recall\", detail_level=\"index\")`"+`.
- Before opening a PR or committing, run `+"`engram check-diff --staged`"+` to verify no active invariants are violated.
- After solving subtle bugs or making architectural trade-offs, record via `+"`engram record`"+` (never store secrets).
`)
		return nil
	case "git":
		fmt.Fprint(w, `# Chain into your existing post-commit hook (never replaces core.hooksPath):
if command -v engram >/dev/null 2>&1; then
  engram hook extract HEAD >/dev/null 2>&1 || true
fi

# Optional pre-commit architectural check (non-blocking warning):
if command -v engram >/dev/null 2>&1; then
  engram check-diff --staged || true
fi
`)
		return nil
	default:
		return fmt.Errorf("unknown agent target %q (supported: claude, agy, cursor, codex, git)", target)
	}
}

func cmdMCP(ctx context.Context, repo, db string, args []string, stderr io.Writer) error {
	fs := newFS("mcp", stderr)
	fs.StringVar(&repo, "repo", repo, "Default Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return mcpserver.RunStdio(ctx, mcpserver.Config{
		DefaultWorkDir: repo,
		DBOverride:     db,
	})
}

func cmdMCPConfig(args []string, stdout, stderr io.Writer) error {
	fs := newFS("mcp-config", stderr)
	bin := fs.String("binary", "engram", "Path to engram binary")
	repo := fs.String("repo", "", "Optional default --repo path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	mcpArgs := []string{"mcp"}
	if strings.TrimSpace(*repo) != "" {
		mcpArgs = append(mcpArgs, "--repo", strings.TrimSpace(*repo))
	}
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"engram": map[string]any{
				"command": *bin,
				"args":    mcpArgs,
			},
		},
	}
	return writeJSON(stdout, cfg)
}
