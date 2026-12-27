<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="engram logo" src="assets/logo-dark.svg" width="64" height="64">
</picture>

# engram

**Local Git-anchored memory store and PR diff guard that keeps AI coding agents from repeating past mistakes or breaking invariants.**

[![Go 1.25+](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&labelColor=18181b&logo=go)](go.mod)
[![Zero CGO](https://img.shields.io/badge/Binary-Single%20Static%20(CGO%3D0)-22c55e?style=flat-square&labelColor=18181b)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-Tool%20%2B%20Resources%20%2B%20Prompts-818cf8?style=flat-square&labelColor=18181b)](#mcp-integration)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square&labelColor=18181b)](LICENSE)

[Features](#features) · [Installation](#installation) · [Quick Start](#quick-start) · [Commands](#commands) · [MCP Integration](#mcp-integration) · [Configuration](#configuration) · [Development](#development)

**English** · [简体中文](README.zh-CN.md)

</div>

`engram` stores engineering decisions, pitfalls, invariants, and dead ends in a local SQLite database inside `<git-common-dir>/engram/engram.db`. Every record stays anchored to real Git commits, file paths, and code symbols, so coding agents get short, current briefings across sessions and worktrees without reading a bloated static prompt file.

## Features

- **Shared across Git worktrees**: All linked worktrees for a repository read and write the same local SQLite database, with optional team sync over Git notes (`refs/notes/engram`) or a tracked `.engram/ledger.jsonl` file.
- **Automatic staleness and symbol drift checks**: Tracks file churn and declaration changes for Go, TypeScript, JavaScript, Python, Rust, and Shell. When anchored code changes significantly, `engram` marks the memory as `aging` or `stale`.
- **PR and pre-commit diff guard**: `engram check-diff` inspects staged changes or a branch diff, finds touched files and symbols, and surfaces every matching `invariant` or `pitfall` before code lands.
- **Progressive context loading**: Start sessions with a compact `prime` index, inspect nearby history with `timeline`, and expand only selected IDs with `show` to keep token usage low.
- **Time-travel and linked memory graph**: Supersede outdated decisions instead of overwriting them, query what was active at any past date with `--as-of`, and link related records with typed edges.
- **Single-tool MCP server**: Exposes all memory actions through one MCP tool, `engram(action=...)`, along with native MCP Resources (`engram://prime`, `engram://status`, `engram://audit`) and Prompts (`review-diff`, `capture-learning`).
- **Built-in secret firewall**: Scans records, edges, imports, exports, and sync payloads to block private keys, provider tokens, and credential strings before persistence.

## Installation

### Go Install

Requires Go 1.25 or newer (no C compiler needed):

```bash
CGO_ENABLED=0 go install github.com/dorokuma/engram/cmd/engram@latest
```

### Build from Source

```bash
git clone https://github.com/dorokuma/engram.git
cd engram
make build
# Output: ./dist/engram
```

## Quick Start

Run inside any Git repository:

```bash
# 1. Initialize the local memory store
engram init

# 2. Record an invariant anchored to a file and symbol
engram record \
  --kind invariant \
  --summary "Never bypass archive size limits or symlink checks on restore" \
  --detail "Zip extraction must enforce streaming byte limits and reject path traversal." \
  --paths "database/dbcore/dbcore.go" \
  --symbols "zipDirectoryExcluding" \
  --tags "security,archive"

# 3. Print a compact briefing for a new agent session
engram prime

# 4. Guard staged changes or a branch diff against active invariants
engram check-diff --base main --strict-invariants
```

When `--strict-invariants` matches one or more active invariants, `engram check-diff` prints the governing records and exits with code `3` so pre-commit hooks or CI can flag the change:

```text
## Engram Diff Guard (branch=main, files=29, symbols=95, governing=2)
Changed files: database/dbcore/dbcore.go, internal/plugin/install.go, ...
Touched symbols: zipDirectoryExcluding, unzipToDirWithLimits, InstallZip, ...

### Invariants (MUST PRESERVE) (1)
- [INVARIANT | mem_23ac78938e4c | stale: 1 commits / 312 lines changed since anchor]
  Never bypass archive size limits or symlink checks on restore
  Anchor: paths=[database/dbcore/dbcore.go] commit=c7459ee symbols=[zipDirectoryExcluding]

check-diff: 1 governing invariant(s) matched (strict mode)
```

## Commands

| Command | Purpose |
| :--- | :--- |
| `engram init` | Create or inspect the repository memory store |
| `engram record` | Save a `decision`, `pitfall`, `invariant`, or `dead_end` with path/symbol anchors |
| `engram prime` | Emit a compact, token-budgeted session briefing |
| `engram search <query>` | Search memories by keywords, paths, symbols, and graph neighbors |
| `engram recall` | Filter memories by kind, path, symbol, tag, or `--as-of` timestamp |
| `engram timeline` | Inspect memories around an anchor ID or date window |
| `engram show <id...>` | Show full record details, drift status, and connected edges |
| `engram link <from> <rel> <to>` | Connect records (`supersedes`, `relates_to`, `depends_on`, `contradicts`, `derived_from`) |
| `engram check-diff` | Surface active invariants and pitfalls governing staged or branch diffs |
| `engram audit` / `verify` | Review drifted memories and refresh anchors after checking the code |
| `engram consolidate` | Detect merged dead ends and near-duplicate records (`--apply` to clean up) |
| `engram sync push\|pull` | Sync via `refs/notes/engram` (default) or `.engram/ledger.jsonl` (`--ledger`) |
| `engram doctor [--fix]` | Check SQLite integrity, file permissions, search index parity, and secrets |

## MCP Integration

Print a ready-to-paste MCP client configuration for your current repository:

```bash
engram mcp-config
```

Generate optional lifecycle hooks for your coding agent or Git:

```bash
engram hook agent claude   # also supports: agy, cursor, codex, git
```

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for Claude Code, Cursor, Codex, Antigravity, and GitHub Actions examples.

## Configuration

`engram` works fully offline out of the box using a built-in local text embedder. Set these optional environment variables to connect an OpenAI-compatible or local Ollama `/v1/embeddings` server (it falls back to offline mode automatically if the endpoint is unreachable):

| Variable | Description |
| :--- | :--- |
| `ENGRAM_EMBED_URL` | Embeddings endpoint URL (for example `http://127.0.0.1:11434/v1/embeddings`) |
| `ENGRAM_EMBED_MODEL` | Embedding model name (for example `nomic-embed-text`) |
| `ENGRAM_EMBED_API_KEY` | Optional Bearer token for hosted embedding endpoints |

Global CLI flags `--repo <dir>` and `--db <path>` override repository detection and database location for any subcommand.

## Security & Trust Boundaries

- **Secret firewall**: Private keys (PEM, PGP, age, PuTTY) are always rejected, even with `--redact`. Provider tokens, database URLs with passwords, and credential assignments are blocked by default or redacted when `--redact` is explicitly passed.
- **Local permissions**: Managed store directories use mode `0700`; database files, SQLite sidecar files (`-wal`/`-shm`), and `export --out` files use mode `0600`.
- **Single-repo isolation**: Each repository is scoped by its own Git identity inside the database, and MCP requests reject relative paths and cross-repository database overrides.

## Development

```bash
make check   # gofmt, go vet, CGO_ENABLED=0 build, go test -race, staticcheck
make build   # build static binary at ./dist/engram
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for storage and indexing details, and [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT. See [LICENSE](LICENSE).
