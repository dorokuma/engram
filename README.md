<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="engram: memory anchored to Git, guardrails before merge" src="assets/hero-dark.svg" width="100%">
</picture>

<p align="center"><strong>Local Git-anchored memory store and PR diff guard that keeps AI coding agents from repeating past mistakes or breaking invariants.</strong></p>

**English** · [简体中文](README.zh-CN.md)

[Features](#features) · [Installation](#installation) · [Quick Start](#quick-start) · [Diff Guard](#engram-diff-guard) · [Commands](#commands) · [MCP](#mcp-integration) · [Configuration](#configuration) · [Security](#security--trust-boundaries) · [Development](#development)

</div>

`engram` keeps engineering decisions, pitfalls, invariants, and dead ends in a local SQLite database at `<git-common-dir>/engram/engram.db`. Every record stays anchored to the commit, file paths, and code symbols it came from, so a coding agent opens a session with a short briefing instead of a long static prompt file, and a branch diff can be checked against the rules that still apply.

## Features

| Feature | What it does |
| :--- | :--- |
| **One store across worktrees** | Every linked worktree of a repository reads and writes the same local SQLite file. Share records with a team over Git notes (`refs/notes/engram`) or a tracked `.engram/ledger.jsonl`. |
| **Freshness and symbol drift** | Tracks file churn and declaration changes for Go, TypeScript, JavaScript, Python, Rust, and Shell, then marks a record `aging` or `stale` once its anchored code moves. |
| **Diff guard before merge** | `engram check-diff` reads staged changes or a branch diff, resolves the touched files and symbols, and surfaces every `invariant` and `pitfall` that governs them. |
| **Progressive context loading** | Start with a compact `prime` index, browse nearby records with `timeline`, and expand only the IDs you need with `show`. |
| **Time travel, typed edges, secret firewall** | Supersede outdated decisions instead of overwriting them, replay any date with `--as-of`, and link records with typed edges. Records, edges, imports, exports, and sync payloads pass a credential scan before storage. |
| **Single-tool MCP server** | All memory actions sit behind one MCP tool, `engram(action=...)`, next to native MCP resources (`engram://prime`, `engram://status`, `engram://audit`) and prompts (`review-diff`, `capture-learning`). |

## Memory Kinds

| Kind | What it records | Reach for it when |
| :--- | :--- | :--- |
| `invariant` | A rule the code must never break | A change could quietly violate a limit or a security check |
| `pitfall` | A failure mode that already cost time | The same trap could come back through a refactor |
| `decision` | A chosen approach and the reason it won | You picked one option over a plausible alternative |
| `dead_end` | An approach that was tried and abandoned | Someone may propose the same idea again next month |

<sub>Legend: amber shield for `invariant`, coral triangle for `pitfall`, violet diamond for `decision`, muted hexagon for `dead_end`.</sub>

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

## Engram Diff Guard

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guard-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/guard-light.svg">
  <img alt="engram check-diff flow: staged or branch diff, touched paths and symbols, matched invariants and pitfalls, then pass with exit 0 or block strict with exit 3; memory freshness runs fresh, aging, stale" src="assets/guard-dark.svg" width="100%">
</picture>

`engram check-diff` reads staged changes (`--staged`) or a branch diff (`--base main`), resolves the files and symbols the diff touches, and prints every active `invariant` and `pitfall` that governs them. Add `--strict-invariants` to turn a match into exit code `3`, which lets a pre-commit hook or a CI job stop the change:

```bash
engram check-diff --staged --strict-invariants     # pre-commit hook
engram check-diff --base main --strict-invariants  # pull request check
```

Real output from a strict branch check:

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

Memories age with the code they point at. `engram audit` reports what drifted as `fresh`, `aging`, or `stale`, and `engram verify <id>` re-anchors a record once you have checked the code. Nothing is overwritten along the way: a newer decision supersedes the older one, and `--as-of` replays the archive as it stood on any date.

## Commands

| Command | Purpose |
| :--- | :--- |
| `engram init` | Create or inspect the repository memory store |
| `engram record` | Save a `decision`, `pitfall`, `invariant`, or `dead_end` with path and symbol anchors |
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

Print an MCP client configuration for the current repository:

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
