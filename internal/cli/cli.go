package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/mcpserver"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
	"github.com/dorokuma/engram/internal/version"
)

// exitError carries a custom non-zero process exit code (e.g. strict diff guard).
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

// usageErr reports a command-line usage mistake (bad flag, bad value, wrong positional count) with exit code 2.
func usageErr(format string, a ...any) error {
	return exitError{code: 2, msg: "error: " + fmt.Sprintf(format, a...)}
}

// helpRequest is returned when -h/--help was requested; Run prints the help text to stdout and exits 0.
type helpRequest struct {
	text string
	fs   *flag.FlagSet
}

func (h helpRequest) Error() string { return flag.ErrHelp.Error() }
func (h helpRequest) Unwrap() error { return flag.ErrHelp }

func isHelpArg(a string) bool { return a == "-h" || a == "--help" || a == "-help" }

// Run executes the engram CLI and returns a Unix exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	var globalRepo, globalDB string
globalFlags:
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		switch {
		case a == "--":
			args = args[1:]
			break globalFlags
		case isHelpArg(a):
			printUsage(stdout)
			return 0
		case a == "-V" || a == "--version" || a == "-version":
			fmt.Fprintf(stdout, "engram %s\n", version.Version)
			return 0
		}
		name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		val, hasVal := "", false
		if i := strings.IndexByte(name, '='); i >= 0 {
			name, val, hasVal = name[:i], name[i+1:], true
		}
		if name != "repo" && name != "db" {
			fmt.Fprintf(stderr, "error: unknown flag %q\n", a)
			printUsage(stderr)
			return 2
		}
		if hasVal {
			args = args[1:]
		} else {
			if len(args) < 2 {
				fmt.Fprintf(stderr, "error: --%s requires a path\n", name)
				return 2
			}
			val = args[1]
			args = args[2:]
		}
		if name == "repo" {
			globalRepo = val
		} else {
			globalDB = val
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
		fmt.Fprintf(stdout, "engram %s\n", version.Version)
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
		err = cmdMCPConfig(globalRepo, globalDB, subArgs, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		var hr helpRequest
		if errors.As(err, &hr) {
			printHelp(stdout, hr)
			return 0
		}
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
  mcp          Start stdio MCP server (single tool + Resources + Prompts); boundary flags:
               --repo/--db/--restrict-to-default-repo/--allowed-roots/--require-project-path/--read-only
  mcp-config   Print ready-to-paste MCP server configuration JSON (same boundary flags)
  version      Print version
`, version.Version)
}

func printHelp(w io.Writer, hr helpRequest) {
	if hr.text != "" {
		fmt.Fprint(w, hr.text)
	}
	if hr.fs != nil {
		if hr.text == "" {
			fmt.Fprintf(w, "Usage: engram %s [flags]\n", hr.fs.Name())
		}
		hasFlags := false
		hr.fs.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprintln(w, "\nFlags:")
			hr.fs.SetOutput(w)
			hr.fs.PrintDefaults()
			hr.fs.SetOutput(io.Discard)
		}
	}
}

// flagTokenCount reports how many argv tokens the flag token tok consumes (1 for bool/inline values, else 2).
func flagTokenCount(fs *flag.FlagSet, tok string) int {
	name := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
	if strings.Contains(name, "=") {
		return 1
	}
	f := fs.Lookup(name)
	if f == nil {
		return 1
	}
	if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
		return 1
	}
	return 2
}

// parseFlags wraps fs.Parse, mapping -h/--help to helpRequest and parse failures to a single exit-2 error.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return helpRequest{fs: fs}
		}
		return usageErr("%s: %v", fs.Name(), err)
	}
	return nil
}

// parseInterspersed parses flags mixed freely before or after positional arguments (like git/gh).
// A bare "--" terminates flag parsing: every later token is a literal positional argument.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	cur := args
	for len(cur) > 0 {
		tok := cur[0]
		if tok == "--" {
			pos = append(pos, cur[1:]...)
			break
		}
		if len(tok) < 2 || tok[0] != '-' {
			pos = append(pos, tok)
			cur = cur[1:]
			continue
		}
		n := flagTokenCount(fs, tok)
		if n > len(cur) {
			n = len(cur)
		}
		if err := parseFlags(fs, cur[:n]); err != nil {
			return nil, err
		}
		cur = cur[n:]
	}
	return pos, nil
}

// parseNoArgs parses a flag-only subcommand, rejecting any positional argument instead of silently
// dropping it (and every flag after it).
func parseNoArgs(fs *flag.FlagSet, args []string) error {
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", fs.Name(), pos[0])
	}
	return nil
}

func newFS(name string, _ io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// flagWasSet reports whether the named flag was explicitly passed on the command line.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func parseKindFlag(raw string, required bool) (memory.Kind, error) {
	k := memory.Kind(strings.ToLower(strings.TrimSpace(raw)))
	if k == "" {
		if required {
			return "", usageErr("--kind is required (decision|pitfall|invariant|dead_end)")
		}
		return "", nil
	}
	if !k.Valid() {
		return "", usageErr("invalid --kind %q (expected decision|pitfall|invariant|dead_end)", raw)
	}
	return k, nil
}

func parseStatusFlag(raw string) (memory.Status, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "all" {
		return "", nil
	}
	st := memory.Status(s)
	if !st.Valid() {
		return "", usageErr("invalid --status %q (expected active|superseded|archived|all)", raw)
	}
	return st, nil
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

// parseTimeFlag parses RFC3339 or YYYY-MM-DD. A date-only value maps to 00:00:00Z, or to the last
// nanosecond of that UTC day when endOfDay is set (inclusive upper bounds such as --until / --as-of).
func parseTimeFlag(raw string, endOfDay bool) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		t = t.UTC()
		if endOfDay {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t, nil
	}
	return time.Time{}, usageErr("invalid timestamp %q (expected RFC3339 or YYYY-MM-DD)", s)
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
	if err := parseNoArgs(fs, args); err != nil {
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
	if err := parseNoArgs(fs, args); err != nil {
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
		if out.Highlights == nil {
			out.Highlights = []memory.ScoredRecord{}
		}
		if out.WorkflowHints == nil {
			out.WorkflowHints = []string{}
		}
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	k, err := parseKindFlag(*kind, true)
	if err != nil {
		return err
	}
	if c := *confidence; math.IsNaN(c) || math.IsInf(c, 0) || c <= 0 || c > 1 {
		return usageErr("invalid --confidence %v (expected a number in (0, 1])", c)
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	res, err := svc.Record(ctx, service.RecordInput{
		Kind:         k,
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}

	level, err := memory.NormalizeDetailLevel(*detail)
	if err != nil {
		return usageErr("%v", err)
	}
	asOf, err := parseTimeFlag(*asOfStr, true)
	if err != nil {
		return err
	}
	k, err := parseKindFlag(*kind, false)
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
		Kind:            k,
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
		if out.Records == nil {
			out.Records = []memory.ScoredRecord{}
		}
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
		return usageErr("usage: engram search <query> [flags]")
	}
	level, err := memory.NormalizeDetailLevel(*detail)
	if err != nil {
		return usageErr("%v", err)
	}
	k, err := parseKindFlag(*kind, false)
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
		Kind:            k,
		DetailLevel:     level,
		MaxTokens:       *maxTokens,
		Limit:           *limit,
		IncludeInactive: *includeAll,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if out.Records == nil {
			out.Records = []memory.ScoredRecord{}
		}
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	since, err := parseTimeFlag(*sinceStr, false)
	if err != nil {
		return err
	}
	until, err := parseTimeFlag(*untilStr, true)
	if err != nil {
		return err
	}
	k, err := parseKindFlag(*kind, false)
	if err != nil {
		return err
	}
	if *before < 0 || *after < 0 {
		return usageErr("--before and --after must be >= 0")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	items, err := svc.Timeline(ctx, service.TimelineInput{
		AnchorID:  *anchor,
		Before:    *before,
		BeforeSet: flagWasSet(fs, "before"),
		After:     *after,
		AfterSet:  flagWasSet(fs, "after"),
		Branch:    *branch,
		Kind:      k,
		Since:     since,
		Until:     until,
		Limit:     *limit,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if items == nil {
			items = []memory.ScoredRecord{}
		}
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
		return usageErr("usage: engram link <from-id> <supersedes|relates_to|depends_on|contradicts|derived_from> <to-id>")
	}
	rel := memory.Relation(strings.ToLower(strings.TrimSpace(pos[1])))
	if !rel.Valid() {
		return usageErr("invalid relation %q (expected supersedes|relates_to|depends_on|contradicts|derived_from)", pos[1])
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	edge, err := svc.Link(ctx, pos[0], rel, pos[2], *note)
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
		return usageErr("usage: engram graph <id> [--depth 2]")
	}
	if *depth < 1 || *depth > 3 {
		return usageErr("invalid --depth %d (expected 1..3)", *depth)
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
		if g.Nodes == nil {
			g.Nodes = []memory.Record{}
		}
		if g.Edges == nil {
			g.Edges = []memory.Edge{}
		}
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
	if err := parseNoArgs(fs, args); err != nil {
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
		if rep.ChangedFiles == nil {
			rep.ChangedFiles = []string{}
		}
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
	if err := parseNoArgs(fs, args); err != nil {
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
	if err := parseNoArgs(fs, args); err != nil {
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
		if rep.Items == nil {
			rep.Items = []service.AuditItem{}
		}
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
		return usageErr("usage: engram verify <id>")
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
	if err := parseNoArgs(fs, args); err != nil {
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	// DoctorAt never mutates permissions before inspecting them (unless --fix) and reports
	// missing/corrupt databases as an unhealthy structured report instead of failing to open.
	rep, err := service.DoctorAt(ctx, repo, db, *fix)
	if err != nil {
		return err
	}
	if *asJSON {
		if err := writeJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		schemaVer := "unknown"
		if rep.Integrity.SchemaVersion != "" {
			schemaVer = "v" + rep.Integrity.SchemaVersion
		}
		fmt.Fprintf(stdout, "Engram Doctor (healthy=%v, schema=%s, embedder=%s)\n  SQLite integrity: %v (%s)\n  Permissions:      dir0700=%v file0600=%v sidecars0600=%v\n  FTS5 parity:      %v (records=%d fts=%d)\n  Vectors:          indexed=%d missing=%d\n  Graph edges:      total=%d orphan=%d\n  Secrets flagged:  %d\n  Sync backends:    notes=%v ledger=%v\n",
			rep.Healthy, schemaVer, rep.Embedder,
			rep.Integrity.SQLiteIntegrityOK, rep.Integrity.IntegrityMessage,
			rep.Integrity.DirModeOK, rep.Integrity.FileModeOK, rep.Integrity.SidecarModeOK,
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}

	stFilter, err := parseStatusFlag(*status)
	if err != nil {
		return err
	}
	k, err := parseKindFlag(*kind, false)
	if err != nil {
		return err
	}

	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	recs, err := svc.List(ctx, store.ListFilter{
		Kind:   k,
		Status: stFilter,
		Branch: strings.TrimSpace(*branch),
		Limit:  *limit,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if recs == nil {
			recs = []memory.Record{}
		}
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
		return usageErr("usage: engram show <id> [id2 ...]")
	}
	ids := make([]string, 0, len(pos))
	seen := make(map[string]bool, len(pos))
	for _, p := range pos {
		id := strings.TrimSpace(p)
		if id == "" {
			return usageErr("show: empty record ID")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	items, err := svc.BatchGet(ctx, ids)
	if err != nil {
		return err
	}
	found := make(map[string]bool, len(items))
	for _, it := range items {
		found[it.Record.ID] = true
	}
	var missing []string
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s", store.ErrNotFound, strings.Join(missing, ", "))
	}

	if len(pos) == 1 {
		if *asJSON {
			return writeJSON(stdout, items[0])
		}
		fmt.Fprint(stdout, service.FormatRecordCardAt(items[0], memory.DetailFull))
		return nil
	}
	if *asJSON {
		if items == nil {
			items = []memory.ScoredRecord{}
		}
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
		return usageErr("usage: engram supersede <old-id> [new-id]")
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
		return usageErr("usage: engram archive <id>")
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
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	// Buffer the complete, firewall-validated JSONL before touching stdout or the destination file.
	var buf bytes.Buffer
	if _, err := svc.ExportJSONL(ctx, &buf); err != nil {
		return err
	}
	if *outPath == "" {
		_, err := stdout.Write(buf.Bytes())
		return err
	}
	return writeFileAtomic(*outPath, buf.Bytes())
}

// writeFileAtomic writes data to a 0600 temp file beside path, fsyncs it, and renames it over path so an
// existing file is either fully replaced (with 0600 mode) or left untouched on any error.
func writeFileAtomic(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cmdImport(ctx context.Context, repo, db string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFS("import", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	inPath := fs.String("in", "", "Input JSONL file path (default stdin)")
	allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
	strict := fs.Bool("strict", false, "Exit non-zero when any line is rejected")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	r := stdin
	if *inPath != "" {
		f, err := os.Open(*inPath)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	stats, err := svc.ImportJSONL(ctx, r, *allowRedact)
	if err != nil {
		return err
	}
	if *asJSON {
		if err := writeJSON(stdout, stats); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Import complete: imported=%d updated=%d edges=%d skipped=%d rejected=%d\n",
			stats.Imported, stats.Updated, stats.EdgesImported, stats.Skipped, stats.Rejected)
	}
	if stats.Rejected > 0 {
		nothingAccepted := stats.Imported == 0 && stats.Updated == 0 && stats.EdgesImported == 0 && stats.Skipped == 0
		if *strict || nothingAccepted {
			return exitError{code: 1, msg: fmt.Sprintf("error: import rejected %d line(s) (malformed, out of scope, or blocked by the secret firewall)", stats.Rejected)}
		}
		fmt.Fprintf(stderr, "warning: import rejected %d line(s); re-run with --strict to fail on rejections\n", stats.Rejected)
	}
	return nil
}

const syncHelp = `Usage: engram sync <push|pull> [--ledger] [--redact] [--json]

  push   Write all records + edges to refs/notes/engram (or .engram/ledger.jsonl with --ledger)
  pull   Merge records + edges from refs/notes/engram (or .engram/ledger.jsonl with --ledger)
`

func cmdSync(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("sync", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	useLedger := fs.Bool("ledger", false, "Use repo-tracked .engram/ledger.jsonl instead of refs/notes/engram")
	allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials on pull")
	asJSON := fs.Bool("json", false, "Output JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		var hr helpRequest
		if errors.As(err, &hr) {
			hr.text = syncHelp
			return hr
		}
		return err
	}
	if len(pos) == 0 {
		return usageErr("usage: engram sync <push|pull> [--ledger] [flags]")
	}
	if len(pos) > 1 {
		return usageErr("sync: unexpected argument %q", pos[1])
	}
	action := pos[0]
	if action != "push" && action != "pull" {
		return usageErr("unknown sync action %q (expected push or pull)", action)
	}

	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	if action == "push" {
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
	}

	var st service.ImportStats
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
}

const hookHelp = `Usage: engram hook <action> [flags]

Actions:
  extract [ref]   Import Engram-* commit trailers from ref (default HEAD) [--redact] [--json]
  snippet         Print a non-invasive Git post-commit snippet
  agent <target>  Print agent integration snippet (claude|agy|cursor|codex|git)
`

const hookAgentHelp = `Usage: engram hook agent <claude|agy|cursor|codex|git>
`

const hookSnippetHelp = `Usage: engram hook snippet
`

const hookExtractHelp = `Usage: engram hook extract [ref] [--redact] [--json]
`

// withHelpText attaches text to a helpRequest error (leaving other errors untouched).
func withHelpText(err error, text string) error {
	var hr helpRequest
	if errors.As(err, &hr) {
		hr.text = text
		return hr
	}
	return err
}

func cmdHook(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: engram hook <extract|snippet|agent> [flags]")
	}
	action := args[0]
	if isHelpArg(action) {
		return helpRequest{text: hookHelp}
	}
	switch action {
	case "snippet":
		fs := newFS("hook snippet", stderr)
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return withHelpText(err, hookSnippetHelp)
		}
		if len(pos) > 0 {
			return usageErr("hook snippet: unexpected argument %q", pos[0])
		}
		fmt.Fprint(stdout, `# Non-invasive Git post-commit snippet (never overrides core.hooksPath):
if command -v engram >/dev/null 2>&1; then
  engram hook extract HEAD >/dev/null 2>&1 || true
fi

# Optional .gitattributes rule for zero-conflict .engram/ledger.jsonl merges:
# .engram/ledger.jsonl merge=union
`)
		return nil
	case "agent":
		fs := newFS("hook agent", stderr)
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return withHelpText(err, hookAgentHelp)
		}
		if len(pos) != 1 {
			return usageErr("usage: engram hook agent <claude|agy|cursor|codex|git>")
		}
		return printAgentHookSnippet(strings.ToLower(strings.TrimSpace(pos[0])), stdout)
	case "extract":
		fs := newFS("hook extract", stderr)
		fs.StringVar(&repo, "repo", repo, "Git repository directory")
		fs.StringVar(&db, "db", db, "Override SQLite database path")
		allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
		asJSON := fs.Bool("json", false, "Output JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return withHelpText(err, hookExtractHelp)
		}
		if len(pos) > 1 {
			return usageErr("hook extract: unexpected argument %q", pos[1])
		}
		ref := "HEAD"
		if len(pos) == 1 {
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
			if recs == nil {
				recs = []memory.Record{}
			}
			return writeJSON(stdout, recs)
		}
		fmt.Fprintf(stdout, "Extracted %d memory record(s) from %s\n", len(recs), ref)
		return nil
	default:
		return usageErr("unknown hook action %q (expected extract, snippet, or agent)", action)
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
		return usageErr("unknown agent target %q (supported: claude, agy, cursor, codex, git)", target)
	}
}

// mcpConfinement carries the validated fail-closed repository boundary flags shared by
// `engram mcp` and `engram mcp-config`.
type mcpConfinement struct {
	repo                  string
	restrictToDefaultRepo bool
	allowedRoots          []string
	requireProjectPath    bool
}

// parseMCPConfinement validates the boundary flags up front so a misconfigured hub fails
// closed at startup (exit 2) instead of serving arbitrary host repositories.
func parseMCPConfinement(ctx context.Context, repo string, restrict bool, allowedRootsRaw string, rootsSet, requirePP, readOnly bool) (mcpConfinement, error) {
	// A --read-only server must not persist repo_id while validating its own flags.
	discover := gitctx.Discover
	if readOnly {
		discover = gitctx.DiscoverReadOnly
	}
	c := mcpConfinement{repo: strings.TrimSpace(repo), restrictToDefaultRepo: restrict}
	entries := splitCSV(allowedRootsRaw)
	if rootsSet && len(entries) == 0 {
		// An explicitly passed but empty/blank/comma-only allow-list must never degrade into
		// an unconstrained server; fail closed like every other malformed boundary flag.
		return mcpConfinement{}, usageErr("--allowed-roots was set but contains no directory (expected comma-separated absolute paths)")
	}
	for _, entry := range entries {
		if !filepath.IsAbs(entry) {
			return mcpConfinement{}, usageErr("--allowed-roots entry %q must be an absolute path", entry)
		}
		if fi, err := os.Stat(entry); err != nil || !fi.IsDir() {
			return mcpConfinement{}, usageErr("--allowed-roots entry %q must be an existing directory", entry)
		}
		// Pin the resolved real directory at startup so re-pointing a root symlink while the
		// long-lived server runs can never widen the sandbox.
		real, err := filepath.EvalSymlinks(filepath.Clean(entry))
		if err != nil {
			return mcpConfinement{}, usageErr("--allowed-roots entry %q cannot be resolved: %v", entry, err)
		}
		c.allowedRoots = append(c.allowedRoots, real)
	}
	if restrict {
		if c.repo == "" {
			return mcpConfinement{}, usageErr("--restrict-to-default-repo requires --repo pointing to a valid Git repository")
		}
		if _, err := discover(ctx, c.repo); err != nil {
			return mcpConfinement{}, usageErr("--restrict-to-default-repo requires --repo pointing to a valid Git repository: %v", err)
		}
	}
	if len(c.allowedRoots) > 0 && c.repo != "" {
		// A pinned default repository must itself satisfy the allow-list: otherwise every tool
		// call omitting project_path, and all MCP resources, would serve a repository outside
		// the configured roots.
		info, err := discover(ctx, c.repo)
		if err != nil {
			return mcpConfinement{}, usageErr("--repo %q must be a valid Git repository when --allowed-roots is set: %v", c.repo, err)
		}
		if !mcpserver.RepoWithinAllowedRoots(c.allowedRoots, info) {
			return mcpConfinement{}, usageErr("--repo %q escapes configured --allowed-roots", c.repo)
		}
	}
	// A multi-repo allow-list without a pinned default repo cannot answer implicit
	// project_path calls, so require an explicit one instead of consulting os.Getwd().
	c.requireProjectPath = requirePP || (len(c.allowedRoots) > 0 && c.repo == "")
	return c, nil
}

func cmdMCP(ctx context.Context, repo, db string, args []string, stderr io.Writer) error {
	fs := newFS("mcp", stderr)
	fs.StringVar(&repo, "repo", repo, "Default Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	restrict := fs.Bool("restrict-to-default-repo", false, "Reject any project_path resolving to a different Git repository than --repo")
	allowedRootsRaw := fs.String("allowed-roots", "", "Comma-separated absolute directories confining project_path worktree and common dir")
	requirePP := fs.Bool("require-project-path", false, "Require every tool call to pass an explicit absolute project_path (disables os.Getwd() fallback)")
	readOnly := fs.Bool("read-only", false, "Serve only read actions (prime, recall, timeline, batch_get, graph, check_diff, list, get, audit, consolidate, doctor) without ever creating or mutating the store")
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	conf, err := parseMCPConfinement(ctx, repo, *restrict, *allowedRootsRaw, flagWasSet(fs, "allowed-roots"), *requirePP, *readOnly)
	if err != nil {
		return err
	}
	err = mcpserver.RunStdio(ctx, mcpserver.Config{
		DefaultWorkDir:        conf.repo,
		DBOverride:            db,
		RestrictToDefaultRepo: conf.restrictToDefaultRepo,
		AllowedRoots:          conf.allowedRoots,
		RequireProjectPath:    conf.requireProjectPath,
		ReadOnly:              *readOnly,
	})
	if err != nil && ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, ctx.Err())) {
		// SIGINT/SIGTERM-driven shutdown (main cancels ctx) is a clean exit, not a failure.
		return nil
	}
	return err
}

func cmdMCPConfig(globalRepo, globalDB string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("mcp-config", stderr)
	bin := fs.String("binary", "engram", "Path to engram binary")
	repo := fs.String("repo", globalRepo, "Optional default --repo path")
	db := fs.String("db", globalDB, "Optional default --db path")
	restrict := fs.Bool("restrict-to-default-repo", false, "Pin the generated MCP server to --repo (reject cross-repo project_path)")
	allowedRootsRaw := fs.String("allowed-roots", "", "Comma-separated absolute directories confining project_path")
	requirePP := fs.Bool("require-project-path", false, "Require an explicit absolute project_path on every tool call")
	readOnly := fs.Bool("read-only", false, "Generate a read-only MCP server (no store creation, migration, or writes)")
	if err := parseNoArgs(fs, args); err != nil {
		return err
	}
	conf, err := parseMCPConfinement(context.Background(), *repo, *restrict, *allowedRootsRaw, flagWasSet(fs, "allowed-roots"), *requirePP, *readOnly)
	if err != nil {
		return err
	}
	mcpArgs := []string{"mcp"}
	if conf.repo != "" {
		mcpArgs = append(mcpArgs, "--repo", conf.repo)
	}
	if strings.TrimSpace(*db) != "" {
		mcpArgs = append(mcpArgs, "--db", strings.TrimSpace(*db))
	}
	if conf.restrictToDefaultRepo {
		mcpArgs = append(mcpArgs, "--restrict-to-default-repo")
	}
	if len(conf.allowedRoots) > 0 {
		mcpArgs = append(mcpArgs, "--allowed-roots", strings.Join(conf.allowedRoots, ","))
	}
	if conf.requireProjectPath {
		mcpArgs = append(mcpArgs, "--require-project-path")
	}
	if *readOnly {
		mcpArgs = append(mcpArgs, "--read-only")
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
