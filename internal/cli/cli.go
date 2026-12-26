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

	"github.com/dorokuma/engram/internal/mcpserver"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/service"
	"github.com/dorokuma/engram/internal/store"
)

const Version = "0.1.0"

// Run executes the engram CLI and returns a Unix exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	// Parse optional global flags before the subcommand (--repo, --db).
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
	case "record":
		err = cmdRecord(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "recall":
		err = cmdRecall(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "search":
		err = cmdSearch(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "status":
		err = cmdStatus(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "audit":
		err = cmdAudit(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
	case "verify":
		err = cmdVerify(ctx, globalRepo, globalDB, subArgs, stdout, stderr)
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
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `engram %s — Git-native cross-session living memory for coding agents

Usage:
  engram [--repo <dir>] [--db <path>] <command> [flags]

Commands:
  init        Initialize or inspect the shared Git memory store
  record      Save a Git-anchored decision, pitfall, invariant, or dead_end
  recall      Retrieve ranked, drift-annotated memories within a token budget
  search      Shorthand for recall using positional search keywords
  status      Show repository identity, store path, and memory freshness summary
  audit       Check active memories against HEAD for file churn & merged dead_ends
  verify      Confirm a stale memory still holds and re-anchor it to HEAD
  list        List stored memories in this repository
  show        Show full details of a single memory ID
  supersede   Mark an older memory as superseded by a newer one
  archive     Archive an obsolete memory
  export      Export redacted JSONL ledger to stdout or file
  import      Import JSONL ledger idempotently through the secret firewall
  sync        Sync redacted memories with refs/notes/engram (push | pull)
  hook        Git commit trailer extraction & non-invasive hook snippet
  mcp         Start the stdio MCP server (single multiplexed 'engram' tool)
  mcp-config  Print ready-to-paste MCP server configuration JSON
  version     Print version
`, Version)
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
	fmt.Fprintf(stdout, "Engram initialized\n  RepoID:   %s\n  Worktree: %s (worktree=%v)\n  Branch:   %s\n  DB:       %s\n  Active:   %d\n",
		res.Repo.RepoID, res.Repo.WorktreeRoot, res.Repo.IsWorktree, res.Repo.Branch, res.DBPath, res.ActiveRecords)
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
	symbolsCSV := fs.String("symbols", "", "Comma-separated symbol names")
	tagsCSV := fs.String("tags", "", "Comma-separated tags")
	supersedes := fs.String("supersedes", "", "Mark existing memory ID as superseded")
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
		AllowRedact:  *allowRedact,
		Force:        *force,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "Recorded %s [%s] paths=[%s] branch=%s\n",
		res.Record.ID, res.Record.Kind, strings.Join(res.Record.PathGlobs, ", "), res.Record.BranchHint)
	if len(res.RedactedFindings) > 0 {
		fmt.Fprintf(stdout, "Note: redacted %d credential match(es) before persisting.\n", len(res.RedactedFindings))
	}
	return nil
}

func cmdRecall(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("recall", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	pathsCSV := fs.String("paths", "", "Comma-separated target paths")
	query := fs.String("query", "", "Free-text or symbol query")
	kind := fs.String("kind", "", "Filter by kind")
	maxTokens := fs.Int("max-tokens", service.DefaultMaxTokens, "Maximum token budget")
	limit := fs.Int("limit", 0, "Maximum records to return")
	includeAll := fs.Bool("all", false, "Include superseded and archived records")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	out, err := svc.Recall(ctx, service.RecallInput{
		Paths:           splitCSV(*pathsCSV),
		Query:           *query,
		Kind:            memory.Kind(strings.TrimSpace(*kind)),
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
	fmt.Fprintf(stdout, "Engram Audit (active=%d fresh=%d aging=%d stale=%d unknown=%d merged_dead_ends=%d)\n",
		rep.TotalActive, rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.MergedDeadEnds)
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: engram show <id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rec, err := svc.Get(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rec)
	}
	fmt.Fprintf(stdout, "ID:       %s\nKind:     %s\nStatus:   %s\nSummary:  %s\n", rec.ID, rec.Kind, rec.Status, rec.Summary)
	if rec.Detail != "" {
		fmt.Fprintf(stdout, "Detail:   %s\n", rec.Detail)
	}
	fmt.Fprintf(stdout, "Paths:    %s\nCommit:   %s\nBranch:   %s\nCreated:  %s\n",
		strings.Join(rec.PathGlobs, ", "), rec.CommitSHA, rec.BranchHint, rec.CreatedAt.Format("2006-01-02T15:04:05Z"))
	if rec.SupersededBy != "" {
		fmt.Fprintf(stdout, "Replaced: %s\n", rec.SupersededBy)
	}
	return nil
}

func cmdSupersede(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("supersede", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: engram supersede <old-id> [new-id]")
	}
	oldID := fs.Arg(0)
	newID := ""
	if fs.NArg() == 2 {
		newID = fs.Arg(1)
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

func cmdVerify(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("verify", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: engram verify <id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	rec, err := svc.Verify(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, rec)
	}
	fmt.Fprintf(stdout, "Verified %s -> re-anchored at %s (branch=%s)\n", rec.ID, rec.CommitSHA, rec.BranchHint)
	return nil
}

func cmdArchive(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("archive", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: engram archive <id>")
	}
	svc, err := service.Open(ctx, repo, db)
	if err != nil {
		return err
	}
	defer svc.Close()

	id := fs.Arg(0)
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
	fmt.Fprintf(stdout, "Import complete: imported=%d updated=%d skipped=%d rejected=%d\n", stats.Imported, stats.Updated, stats.Skipped, stats.Rejected)
	return nil
}

func cmdSync(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: engram sync <push|pull> [flags]")
	}
	action := args[0]
	fs := newFS("sync "+action, stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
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
		st, err := svc.SyncNotesPull(ctx, *allowRedact)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(stdout, st)
		}
		fmt.Fprintf(stdout, "Pulled refs/notes/engram: imported=%d updated=%d skipped=%d rejected=%d\n", st.Imported, st.Updated, st.Skipped, st.Rejected)
		return nil
	default:
		return fmt.Errorf("unknown sync action %q (expected push or pull)", action)
	}
}

func cmdHook(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: engram hook <extract|snippet> [flags]")
	}
	action := args[0]
	switch action {
	case "snippet":
		fmt.Fprint(stdout, `# Add this non-invasive snippet to your global or repo post-commit hook
# (never overrides core.hooksPath):
if command -v engram >/dev/null 2>&1; then
  engram hook extract HEAD >/dev/null 2>&1 || true
fi
`)
		return nil
	case "extract":
		fs := newFS("hook extract", stderr)
		fs.StringVar(&repo, "repo", repo, "Git repository directory")
		fs.StringVar(&db, "db", db, "Override SQLite database path")
		allowRedact := fs.Bool("redact", false, "Redact non-PEM credentials instead of rejecting")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ref := "HEAD"
		if fs.NArg() > 0 {
			ref = fs.Arg(0)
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
		return fmt.Errorf("unknown hook action %q (expected extract or snippet)", action)
	}
}

func cmdSearch(ctx context.Context, repo, db string, args []string, stdout, stderr io.Writer) error {
	fs := newFS("search", stderr)
	fs.StringVar(&repo, "repo", repo, "Git repository directory")
	fs.StringVar(&db, "db", db, "Override SQLite database path")
	pathsCSV := fs.String("paths", "", "Comma-separated target paths")
	kind := fs.String("kind", "", "Filter by kind")
	maxTokens := fs.Int("max-tokens", service.DefaultMaxTokens, "Maximum token budget")
	limit := fs.Int("limit", 0, "Maximum records to return")
	includeAll := fs.Bool("all", false, "Include superseded and archived records")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" {
		return errors.New("usage: engram search <query> [flags]")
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
		"total_records":    len(allRecs),
		"active":           rep.TotalActive,
		"superseded":       superseded,
		"archived":         archived,
		"fresh":            rep.FreshCount,
		"aging":            rep.AgingCount,
		"stale":            rep.StaleCount,
		"unknown":          rep.UnknownCount,
		"merged_dead_ends": rep.MergedDeadEnds,
	}
	if *asJSON {
		return writeJSON(stdout, payload)
	}
	info := svc.Repo()
	fmt.Fprintf(stdout, "Engram Status\n  RepoID:   %s\n  Worktree: %s (worktree=%v)\n  Branch:   %s (HEAD=%s)\n  DB:       %s\n  Records:  total=%d active=%d superseded=%d archived=%d\n  Health:   fresh=%d aging=%d stale=%d unknown=%d merged_dead_ends=%d\n",
		info.RepoID, info.WorktreeRoot, info.IsWorktree, info.Branch, info.HeadSHA,
		svc.DBPath(), len(allRecs), rep.TotalActive, superseded, archived,
		rep.FreshCount, rep.AgingCount, rep.StaleCount, rep.UnknownCount, rep.MergedDeadEnds)
	return nil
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
