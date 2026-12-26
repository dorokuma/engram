# Engram Architecture & Roadmap

## 1. Problem Statement

Modern software development involves multiple autonomous agents operating asynchronously across branches and worktrees. Existing memory solutions fail in three ways:
1. **Unanchored Vector Blobs**: Generic RAG stores chat snippets without knowing which Git branch, commit, or file version they apply to—polluting agents with obsolete facts.
2. **Static Markdown Rot**: Manual instruction files grow unboundedly, burning context tokens on irrelevant directories while going stale silently.
3. **Single-Tool Lock-in**: Session transcript recall tools only remember history inside a single vendor's session ID rather than sharing institutional codebase memory across tools.

## 2. Core Data Model

Every `Record` in Engram is an immutable or versioned engineering fact anchored to Git topology:

- **Kind**:
  - `decision` (ADR): Why approach B was chosen over A, trade-offs, and constraints.
  - `pitfall`: Root cause and prevention rule from a real bugfix or incident.
  - `invariant`: Implicit module/concurrency/security contract that future edits must preserve.
  - `dead_end`: Failed trial path on the active branch so new agent sessions do not repeat it.
- **Anchors**:
  - `repo_id`: Canonical repository fingerprint.
  - `commit_sha` & `branch_hint`: Git provenance when recorded.
  - `path_globs` & `symbols`: Affected directories, files, or symbol names.
- **Lifecycle & Freshness**:
  - `status`: `active` | `superseded` | `archived`.
  - **Git Drift Score**: Computed incrementally via `git rev-list` / `git diff --stat` between `commit_sha` and `HEAD` on anchored `path_globs`. High file churn marks an entry `needs_verification` instead of asserting stale rules blindly.

## 3. Storage & Sync Topology

- **Local Engine**: Per-repo SQLite WAL database (`.git/engram/engram.db`, mode `0700`) powered by `modernc.org/sqlite` with FTS5 lexical BM25 + optional lightweight embedding vectors.
- **Git-Syncable Ledger (Optional Team Mode)**: Append-only, redacted JSONL ledger stored under a dedicated Git notes ref (`refs/notes/engram`) or `.engram/ledger.jsonl` so memories travel cleanly with `git push`/`git fetch` without cluttering code diffs.
- **Redaction Guard**: Pre-write pipeline scans for API keys, PEM blocks, Bearer tokens, high-entropy secrets, and private URLs before SQLite or JSONL persistence.

## 4. Interfaces

### CLI (`engram`)
- `engram init`: Initialize `.git/engram` store and optional Git hooks.
- `engram record --kind <decision|pitfall|invariant|dead_end> --paths <glob> ...`: Record a structured memory anchored to `HEAD`.
- `engram recall [--paths <files...>] [--query <text>] [--budget <tokens>]`: Retrieve ranked, deduplicated memories for the current working tree / staged diff.
- `engram audit`: Check anchored memories against `HEAD` file churn and surface stale entries.
- `engram mcp`: Start stdio MCP server.

### MCP Tool Contract (Minimal Token Footprint)
Single multiplexed tool `engram` (or two lean tools `engram_recall` + `engram_record`) to avoid schema bloat:
- `recall`: Takes `paths[]`, `query`, and `max_tokens` (default `1200`), returning compact Markdown cards annotated with anchor commit freshness.
- `record`: Validates redaction rules, attaches current `HEAD` + active worktree branch, and persists atomically.

## 5. Phased Roadmap

- **Phase 1 (v0.1 — Core Store & CLI + MCP MVP)**:
  - Pure-Go SQLite FTS5 store, secret redaction firewall, Git `HEAD`/path anchoring, `engram record/recall/mcp`, deterministic unit & integration suite.
- **Phase 2 (v0.2 — Git Drift & Worktree Awareness)**:
  - Automatic `git diff` churn scoring, `.wt` worktree lineage inheritance, dead-end branch scoping (auto-expire `dead_end` records once feature branch merges).
- **Phase 3 (v0.3 — Automated Extraction & Hooks)**:
  - Git commit/PR/diff distiller and agent post-task hook to propose structured `pitfall`/`decision` drafts automatically.
- **Phase 4 (v1.0 — Git Notes Sync & Hybrid Graph Ranking)**:
  - Conflict-free `refs/notes/engram` sync across machines/teams + symbol-level coupling with AST/codegraph metadata.
