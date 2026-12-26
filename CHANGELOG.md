# Changelog

## [Unreleased]

### Added
- **4-Channel RRF Hybrid Search (`internal/embed`, `internal/store`)**: Fuses structural path/symbol anchoring, SQLite FTS5 BM25 + CJK lexical search, dense vector cosine similarity (built-in 256-dim offline camelCase/subword/CJK embedder + optional OpenAI/Ollama HTTP `/v1/embeddings` via `ENGRAM_EMBED_URL` with automatic offline fallback), and 1-hop graph neighbor proximity via Reciprocal Rank Fusion (`k=60`).
- **Bi-Temporal Knowledge Graph & Schema v2 (`internal/memory`, `internal/store`)**: Seamless zero-loss v1 $\rightarrow$ v2 migration adding `valid_from`/`valid_to`, point-in-time `--as-of` historical recall, typed directed `record_edges` (`supersedes`, `relates_to`, `depends_on`, `contradicts`, `derived_from`), access reinforcement, and write-time conflict/overlap warnings.
- **Pure-Go AST & Multi-Language Symbol Drift (`internal/symcheck`)**: Uses `go/parser` + `go/ast` signature hashing plus TS/JS/Python/Rust/Shell extractors to detect renamed/deleted symbols and signature mutations without CGO.
- **3-Layer Progressive Disclosure (`internal/service`, `internal/cli`, `internal/mcpserver`)**: Added `prime` SessionStart/PreCompact briefing, `--detail index|summary|full` tiers, `timeline` chronological neighborhood expansion, and `batch_get` / multi-ID `show` hydration.
- **PR Diff Guard, Hygiene & Dual Sync**: Added `check-diff [--staged|--base|--strict-invariants]`, `consolidate [--apply]`, `doctor [--fix]`, dual Git sync (`refs/notes/engram` + `.engram/ledger.jsonl` including graph edges), and `hook agent <claude|agy|cursor|codex|git>` generators.
- **Full MCP Spec Surface**: Preserved the single multiplexed `engram` tool while adding native MCP Resources (`engram://prime`, `engram://status`, `engram://audit`) and Prompts (`review-diff`, `capture-learning`).
- Core v0.1 foundation: Pure-Go SQLite WAL + FTS5 store, cross-process `flock` cold-start init, deterministic secret firewall, worktree-shared `<git-common-dir>/engram/engram.db`, and unborn-repo `RepoID` migration.
