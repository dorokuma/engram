# Engram

**Git-native cross-session living memory & architectural decision graph for AI coding agents.**

Coding agents (Antigravity, Claude Code, PiG, Codex, Cursor, Aider) suffer from **session amnesia**: every new chat or tool switch loses *why* an approach was rejected, *which* subtle invariant protects a module, and *how* a nasty bug was fixed. Hand-maintained `AGENTS.md` files quickly drift or bloat.

`engram` anchors high-signal engineering memory directly to your **Git commits, branch lineage, and file paths**, serving precise, token-budgeted context across any CLI or MCP-compatible coding agent.

## Core Capabilities (Planned)

- **Git-Anchored Memory Graph**: Links four structured memory kinds (`decision`, `pitfall`, `invariant`, `dead_end`) to concrete Git commits, symbol scopes, and path globs.
- **Staleness & Drift Detection**: Automatically down-ranks or flags memories whose anchored files/symbols have been heavily rewritten since the anchor commit.
- **Zero-CGO Single Binary**: Pure Go (`modernc.org/sqlite` FTS5 + hybrid semantic scoring) functioning simultaneously as CLI (`engram`), Git post-commit/post-rewrite hook, and stdio MCP server (`engram mcp`).
- **Secret Redaction Firewall**: Deterministic secret scanner strips or rejects tokens, keys, and `.env` payloads before persistence.

## Documentation

- Architecture & Phased Roadmap: `docs/ARCHITECTURE.md`
- Agent Development Rules: `AGENTS.md`

## Development

```bash
make check
make build
```
