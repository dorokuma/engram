# Changelog

## [Unreleased]

### Added
- Pure-Go SQLite WAL + FTS5 living memory store (`internal/store`) with `0700`/`0600` permissions, DSN-level `busy_timeout`, `doublestar` glob specificity + CJK/BM25 hybrid ranking, and Last-Write-Wins lifecycle sync.
- Deterministic secret firewall (`internal/redact`) with hard-blocking for PEM private keys, strict rejection / explicit `--redact` masking for provider tokens, JWTs, Bearer tokens, URL credentials, and secret assignments.
- Worktree-aware Git context engine (`internal/gitctx`) sharing `<git-common-dir>/engram/engram.db` across worktrees, unborn-repo `RepoID` migration on first commit, live Git drift scoring (including diverged branches and deleted paths), merged-branch `dead_end` detection, commit trailer extraction, and `refs/notes/engram` sync.
- Orchestration service (`internal/service`) with auto-detected dirty-file recall, mixed ASCII/CJK token-budget packing, duplicate guard, `verify` re-anchoring, JSONL export/import, and Git Notes push/pull.
- Official MCP stdio server (`internal/mcpserver`) exposing a single multiplexed `engram` tool (`recall`, `record`, `audit`, `verify`, `list`, `get`, `supersede`, `archive`, `sync_push`, `sync_pull`), `project_path` multi-repo isolation, and JSON-stringified argument unwrapping middleware.
- Full CLI (`internal/cli`, `cmd/engram`) with `init`, `record`, `recall`, `search`, `status`, `audit`, `verify`, `list`, `show`, `supersede`, `archive`, `export`, `import`, `sync`, `hook`, `mcp`, `mcp-config`, and `version` commands.
