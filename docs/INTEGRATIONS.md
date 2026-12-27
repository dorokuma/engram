# Engram Integrations Guide

## 1. MCP Server Configuration

Engram runs as a stdio MCP server exposing a single multiplexed `engram` tool (19 actions), plus MCP Resources (`engram://prime`, `engram://status`, `engram://audit`) and Prompts (`review-diff`, `capture-learning`).

Generate the exact JSON snippet for your current repository:

```bash
engram mcp-config
# Or target a specific repo path:
engram --repo /path/to/repo mcp-config
```

Example `.mcp.json` / client config:

```json
{
  "mcpServers": {
    "engram": {
      "command": "engram",
      "args": ["--repo", "/path/to/repo", "mcp"]
    }
  }
}
```

### Supported MCP Actions (`engram(action=...)`)
`init`, `prime`, `record`, `recall`, `search`, `timeline`, `batch_get`, `show`, `list`, `link`, `graph`, `check_diff`, `audit`, `verify`, `supersede`, `archive`, `consolidate`, `status`, `doctor`.

---

## 2. Agent Lifecycle Hooks

Generate ready-to-use non-invasive hooks for `SessionStart`, `PreCompact`, or Git `post-commit`:

```bash
engram hook agent claude
engram hook agent cursor
engram hook agent codex
engram hook agent agy
engram hook agent git
```

---

## 3. GitHub Actions PR Diff Guard

Fail or annotate pull requests automatically whenever a diff touches code governed by an active `invariant`:

```yaml
name: Engram Diff Guard
on:
  pull_request:

jobs:
  diff-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Sync ledger & check diff
        run: |
          engram sync pull --ledger || true
          engram check-diff --base "origin/${{ github.base_ref }}" --strict-invariants
```

Exit codes for `engram check-diff`:
- `0`: Clean (or matches found without `--strict-invariants`).
- `2`: Invalid CLI flags or arguments.
- `3`: One or more active `invariant` records govern the diff under `--strict-invariants`.

---

## 4. Optional Dense Embeddings (Ollama / OpenAI)

By default, Engram runs 100% offline with a deterministic 256-dim subword/camelCase/CJK embedder. To upgrade the dense vector channel to a local Ollama or OpenAI-compatible `/v1/embeddings` server (with automatic offline fallback if unreachable):

```bash
export ENGRAM_EMBED_URL="http://127.0.0.1:11434/v1/embeddings"
export ENGRAM_EMBED_MODEL="nomic-embed-text"
# Optional for hosted OpenAI-compatible endpoints:
# export ENGRAM_EMBED_API_KEY="<YOUR_API_KEY>"

# Backfill vectors for existing memories
engram doctor --fix
```

---

## 5. Team Sync Modes

- **Git Notes (default, zero working-tree diff)**:
  ```bash
  engram sync push
  engram sync pull
  ```
- **Tracked JSONL Ledger (PR-reviewable, union-merge friendly)**:
  ```bash
  engram sync push --ledger
  engram sync pull --ledger
  ```
