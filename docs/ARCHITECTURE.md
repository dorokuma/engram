# Engram Architecture (v0.2)

## 1. Design Philosophy: Uniting the Best of 2026 Coding-Agent Memory Paradigms

Engram synthesizes proven mechanisms from leading agent memory systems into a single zero-CGO Go binary (`<20 MB`, sub-30 ms local queries, zero external database or daemon dependencies):

1. **Git-Native & Worktree-Shared (`Beads` / Git-first paradigm)**:
   - Shared SQLite WAL database under `<git-common-dir>/engram/engram.db` (`0700`/`0600`) so all linked `.wt` worktrees share institutional memory safely under cross-process `flock` initialization + busy retries.
   - Dual zero-conflict Git sync: default `refs/notes/engram` (zero code-diff pollution) and optional repo-tracked `.engram/ledger.jsonl` (with `merge=union` support), both LWW-convergent and including graph edges.
2. **4-Channel Reciprocal Rank Fusion (`RRF`, `k=60`)**:
   - **Path + Symbol Structural Channel**: `doublestar` glob specificity + exact symbol match.
   - **Sparse Lexical Channel**: SQLite FTS5 BM25 + CJK unigram/bigram exact overlap.
   - **Dense Vector Channel**: Pure-Go packed float32 BLOB table (`record_vectors`) powered offline by a deterministic 256-dim subword/camelCase/CJK feature-hashing embedder, automatically upgrading to any OpenAI/Ollama `/v1/embeddings` endpoint when `ENGRAM_EMBED_URL` is configured (with graceful offline fallback).
   - **Graph Proximity Channel**: 1-hop boost across active typed `record_edges`.
3. **3-Layer Progressive Disclosure (`claude-mem` paradigm)**:
   - `prime` / `recall --detail index` (~15–20 tokens/record) $\rightarrow$ `timeline` chronological neighborhood $\rightarrow$ `batch_get` / `show id1 id2` full hydration + edges. Cuts prompt context overhead by 4x–10x.
4. **Bi-Temporal Knowledge Graph (`Zep / Graphiti` paradigm)**:
   - Non-destructive invalidation via `valid_from`/`valid_to`, point-in-time historical queries (`--as-of`), typed directed edges (`supersedes`, `relates_to`, `depends_on`, `contradicts`, `derived_from`), write-time overlap/conflict detection, and access reinforcement.
5. **Pure-Go AST & Multi-Language Symbol Drift (`codebase-memory-mcp` paradigm without CGO)**:
   - Uses Go stdlib `go/parser` + `go/ast` to hash canonical declaration signatures (immune to body-only edits, catches signature mutations and renamed/deleted symbols), plus lightweight declaration extractors for TypeScript/JavaScript, Python, Rust, and Shell.
6. **PR / Pre-Commit Architectural Guard & Agent Hooks**:
   - `engram check-diff [--staged | --base main] [--strict-invariants]` extracts changed files and diff-touched symbols to surface governing `invariant` and `pitfall` rules automatically.
   - `engram hook agent <claude|agy|cursor|codex|git>` emits safe non-invasive lifecycle hook configurations (`SessionStart` / `PreCompact` / `post-commit`).
7. **Deterministic Secret Firewall**:
   - Guards `record`, `link`, `export`, `import`, `sync`, and `doctor`: PEM private keys are unconditionally blocked; high-confidence provider tokens are never bypassed by placeholder heuristics.

## 2. Schema v3 (Zero-Loss Auto-Migration from v1/v2)

- `records`: Core bi-temporal memory entities (`id`, `repo_id`, `kind`, `status`, `summary`, `detail`, `commit_sha`, `branch_hint`, `path_globs_json`, `symbols_json`, `symbol_anchors_json`, `tags_json`, `superseded_by`, `confidence`, `access_count`, `last_recalled_at`, `valid_from`, `valid_to`, `created_at`, `updated_at`).
- `records_fts`: SQLite FTS5 (`unicode61`) virtual table synchronized atomically and repairable via `engram doctor --fix`.
- `record_edges`: Bi-temporal directed relationship graph.
- `record_vectors`: Pure-Go packed little-endian float32 L2-normalized embedding BLOBs keyed by composite primary key `(repo_id, record_id, model)`; `records` and `record_edges` likewise use composite `(repo_id, id)` primary keys for strict multi-repo isolation.

## 3. MCP Protocol Surface (Zero Tool Bloat)

- **Single Tool**: `engram(action=...)` covering 18 actions + `argUnwrapMiddleware`.
- **Native MCP Resources**: `engram://prime`, `engram://status`, `engram://audit`.
- **Native MCP Prompts**: `review-diff`, `capture-learning`.
