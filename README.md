<div align="center">

# Engram

**Git-native bi-temporal living memory, AST drift detector & PR diff guard for AI coding agents.**

[![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Zero CGO](https://img.shields.io/badge/CGO-0%20(Static%20Binary)-2EA043)](#installation)
[![SQLite FTS5 + RRF](https://img.shields.io/badge/Search-4--Channel%20RRF-6E56CF)](#architecture)
[![MCP Ready](https://img.shields.io/badge/MCP-Tool%20%2B%20Resources%20%2B%20Prompts-F97316)](docs/INTEGRATIONS.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

*Stop letting coding agents repeat yesterday's mistakes or silently break undocumented invariants.*

</div>

---

## Why Engram?

AI coding agents (Claude Code, Antigravity, Cursor, Codex, Aider) suffer from **session amnesia**: every new chat, branch switch, or context compaction erases *why* a design was chosen, *which* subtle invariant protects a module, and *which* dead end already failed. Hand-maintained `AGENTS.md` files quickly bloat or drift out of sync with the codebase.

**Engram** anchors high-signal engineering memory directly to **Git commits, file globs, and AST symbol signatures** inside a single zero-CGO static binary (`~14 MB`), serving fast, token-budgeted context over CLI, Git hooks, and MCP.

- **Git & Worktree Native**: Shared SQLite WAL store under `<git-common-dir>/engram/engram.db` (`0700`/`0600`) across all linked worktrees, plus zero-conflict dual sync (`refs/notes/engram` or `.engram/ledger.jsonl`).
- **4-Channel RRF Hybrid Search**: Fuses path/symbol anchoring, SQLite FTS5 BM25 + CJK lexical matching, dense vector cosine similarity (built-in 256-dim offline embedder or OpenAI/Ollama `/v1/embeddings`), and 1-hop graph proximity (`k=60`).
- **Pure-Go AST Symbol Drift**: Tracks canonical Go `go/ast` declaration signatures (plus TS/JS/Python/Rust/Shell extractors) so memories automatically flag `aging` or `stale` when underlying code shifts.
- **PR / Pre-Commit Diff Guard**: `engram check-diff --strict-invariants` extracts diff-touched files and symbols and surfaces every governing `invariant` and `pitfall` before code lands.
- **3-Layer Progressive Disclosure**: `prime` (~20 tokens/entry) -> `timeline` neighborhood -> `show` / `batch_get` full hydration — cutting prompt overhead by 4x–10x.
- **Deterministic Secret Firewall**: Guards every write, import, sync, and export path against private keys, provider tokens, connection strings, and env/JSON secrets.

---

## Architecture

```mermaid
flowchart LR
    Agent["Coding Agent / CLI / CI"] -->|"CLI or single MCP tool"| Svc["Service Engine"]
    Svc -->|"4-Channel RRF"| Store["SQLite WAL + FTS5 + Vectors<br/>(Schema v3, Composite PKs)"]
    Svc -->|"Commit & Diff Lineage"| Git["Git Context<br/>(Worktree-shared + Notes/Ledger)"]
    Svc -->|"AST Signature Hashing"| AST["SymCheck<br/>(Go AST + TS/JS/Py/Rust/Sh)"]
    Svc -->|"Pre-Persist Guard"| Redact["Deterministic Secret Firewall"]
```

---

## 60-Second Quickstart

```bash
# 1. Initialize the worktree-shared store inside your Git repo
engram init

# 2. Anchor a high-signal invariant to real files and symbols
engram record \
  --kind invariant \
  --summary "Never bypass SSRF and archive bounds on restore/OAuth paths" \
  --detail "Restore and plugin zip extraction must enforce streaming size limits and reject symlinks." \
  --paths "database/dbcore/dbcore.go" \
  --symbols "zipDirectoryExcluding" \
  --tags "security,ssrf,bounds"

# 3. Prime a new agent session with a compact, token-budgeted index
engram prime

# 4. Guard a PR or staged diff against active invariants (exits 3 on strict match)
engram check-diff --base main --strict-invariants
```

### Real Output (`engram check-diff --strict-invariants`)

```text
## Engram Diff Guard (branch=main, files=29, symbols=95, governing=2)
Changed files: database/dbcore/dbcore.go, internal/plugin/install.go, ...
Touched symbols: zipDirectoryExcluding, unzipToDirWithLimits, InstallZip, ...

### Invariants (MUST PRESERVE) (1)
- [INVARIANT | mem_23ac78938e4c | stale: 1 commits / 312 lines changed since anchor — verify before trusting]
  Server security bounds and SSRF validation must hold on restore/OAuth paths
  Anchor: paths=[database/dbcore/dbcore.go] commit=c7459ee symbols=[zipDirectoryExcluding]

check-diff: 1 governing invariant(s) matched (strict mode)
```

---

## Comparison

| Capability | Static `AGENTS.md` | `claude-mem` | `Beads` | `Graphiti` | **Engram** |
|---|:---:|:---:|:---:|:---:|:---:|
| Zero-daemon single binary (no Python/Docker/Neo4j) | — | No | Yes | No | **Yes (~14 MB, CGO=0)** |
| Git commit + AST symbol drift detection | No | No | Partial | No | **Yes (Go AST + 5 langs)** |
| Bi-temporal history (`--as-of`) + typed graph | No | No | Partial | Yes | **Yes (SQLite Schema v3)** |
| PR / pre-commit diff invariant guard | No | No | No | No | **Yes (`check-diff`)** |
| 3-layer progressive disclosure (`prime`->`timeline`->`show`) | No | Yes | No | No | **Yes** |
| Single-tool MCP + Resources + Prompts | No | Partial | Partial | Partial | **Yes** |
| Built-in deterministic secret firewall | No | No | No | No | **Yes** |

---

## Verified Performance

Measured with the static zero-CGO binary (`CGO_ENABLED=0`) on Linux x86_64 (Intel i5-1235U):

| Workload | Measured Latency |
|---|---:|
| `engram init` on a **15,011-file / 1,939-commit** monorepo | **14.4 ms** |
| `engram record` (with path anchor + vector indexing) | **18.8 ms** |
| `engram search` (4-channel RRF) | **22.5 ms** |
| `engram audit` / `engram doctor` | **20.7 ms** |
| `engram check-diff --base HEAD~5` on 15k-file repo | **61.6 ms** |
| `engram prime` on 15k-file repo | **79.5 ms** |
| `BenchmarkStoreFourChannelRRF1000` (1,000 records, 4-channel RRF) | **19.3 ms/op** |

---

## Installation

### Build from Source (Go 1.25+, zero CGO)

```bash
git clone https://github.com/dorokuma/engram.git
cd engram
make build
# Binary: ./dist/engram (statically linked, ~14 MB)
```

### Go Install

```bash
CGO_ENABLED=0 go install github.com/dorokuma/engram/cmd/engram@latest
```

---

## Agent & MCP Integration

Engram exposes **one multiplexed MCP tool** (`engram(action=...)`, zero tool bloat) plus native MCP Resources (`engram://prime`, `engram://status`, `engram://audit`) and Prompts (`review-diff`, `capture-learning`).

```bash
# Print ready-to-paste MCP server configuration
engram mcp-config

# Generate non-invasive lifecycle hooks for your agent or Git
engram hook agent claude   # also supports: agy, cursor, codex, git
```

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for copy-paste configs (Claude Code, Cursor, Codex CLI, Antigravity, GitHub Actions PR guard, and Ollama/OpenAI dense embeddings).

---

## Security & Hygiene

- **Secret Firewall**: Unconditionally blocks private keys (PEM/PGP/AGE/PuTTY) even under `--redact`; detects provider tokens, DB/Redis/Telegram credentials, and JSON/env-var secrets across all record fields, edges, imports, exports, and Git sync.
- **Strict File Permissions**: Managed store directory is `0700`; database, `-wal`, `-shm`, and `export --out` files are `0600` with atomic temp-file writes.
- **Self-Healing Diagnostics**: Run `engram doctor` (read-only audit) or `engram doctor --fix` (repairs permissions, FTS5 index parity, and missing vectors).

---

## Documentation

- [Architecture & Schema v3](docs/ARCHITECTURE.md)
- [Agent, MCP & CI Integrations](docs/INTEGRATIONS.md)
- [Changelog](CHANGELOG.md)
- [Development Rules](AGENTS.md)

## License

MIT — see [LICENSE](LICENSE).
