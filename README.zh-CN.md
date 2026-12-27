<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="engram logo" src="assets/logo-dark.svg" width="64" height="64">
</picture>

# engram

**锚定在 Git 提交与代码符号上的本地记忆库和 PR 变更守卫，帮 AI 编程助手记住关键决策、避开踩过的坑。**

[![Go 1.25+](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&labelColor=18181b&logo=go)](go.mod)
[![零 CGO](https://img.shields.io/badge/%E4%BA%8C%E8%BF%9B%E5%88%B6-%E5%8D%95%E6%96%87%E4%BB%B6%E9%9D%99%E6%80%81%20(CGO%3D0)-22c55e?style=flat-square&labelColor=18181b)](#安装)
[![MCP 服务](https://img.shields.io/badge/MCP-Tool%20%2B%20Resources%20%2B%20Prompts-818cf8?style=flat-square&labelColor=18181b)](#mcp-接入)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square&labelColor=18181b)](LICENSE)

[核心功能](#核心功能) · [安装](#安装) · [快速开始](#快速开始) · [常用命令](#常用命令) · [MCP 接入](#mcp-接入) · [配置说明](#配置说明) · [本地开发](#本地开发)

[English](README.md) · **简体中文**

</div>

`engram` 把项目里的架构决策、踩坑记录、不可破坏的约束和失败尝试，存进仓库本地的 `<git-common-dir>/engram/engram.db`。每条记忆都会绑定具体的 Git 提交、文件路径和函数符号，AI 助手开新会话或切换分支时，按需拿几条最相关的精简摘要就行，不用反复啃越来越长的静态提示词。

## 核心功能

- **多 worktree 天然共享**：同一仓库下的所有 Git worktree 共用一份本地 SQLite 数据库；需要团队同步时，可用 Git notes（`refs/notes/engram`，不污染代码 diff）或仓库内的 `.engram/ledger.jsonl` 文件。
- **自动发现过期记忆与符号漂移**：持续跟踪锚定文件的改动和函数声明变化（支持 Go、TypeScript、JavaScript、Python、Rust 和 Shell）。一旦相关代码被大幅改写，记忆会自动标出 `aging` 或 `stale`。
- **提交前与 PR 变更检查**：`engram check-diff` 会扫描暂存区或分支差异涉及的文件和符号，在代码合入前主动列出所有命中的约束（`invariant`）与踩坑提醒（`pitfall`）。
- **分层按需加载，省 token**：新会话先用 `prime` 拉一份极短索引，再按需要用 `timeline` 看前后上下文，最后只对挑中的 ID 调 `show` 展开全文。
- **支持时间回溯与关系图**：过时决策不会被粗暴覆盖，而是标记替代关系；可以用 `--as-of` 查任意历史时间点生效的规则，也能用有向边把相关记录串成图。
- **单工具 MCP 服务**：通过一个 `engram(action=...)` 工具提供全部记忆操作，不占满模型上下文的工具列表，同时提供原生 MCP Resources（`engram://prime`、`engram://status`、`engram://audit`）和 Prompts（`review-diff`、`capture-learning`）。
- **内置密钥拦截**：写入、导入、导出和同步都会先过密钥扫描，自动拦截私钥、各类平台 Token 和带密码的连接串。

## 安装

### 通过 Go 安装

需要 Go 1.25 或更高版本，不依赖 C 编译器：

```bash
CGO_ENABLED=0 go install github.com/dorokuma/engram/cmd/engram@latest
```

### 从源码编译

```bash
git clone https://github.com/dorokuma/engram.git
cd engram
make build
# 生成的静态二进制位于 ./dist/engram
```

## 快速开始

在任意 Git 仓库里执行：

```bash
# 1. 初始化当前仓库的本地记忆库
engram init

# 2. 记录一条绑定到具体文件和函数的硬约束
engram record \
  --kind invariant \
  --summary "备份恢复时严禁绕过压缩包体积上限与符号链接校验" \
  --detail "解压逻辑必须流式限制总字节数，并拒绝路径穿越与符号链接。" \
  --paths "database/dbcore/dbcore.go" \
  --symbols "zipDirectoryExcluding" \
  --tags "security,archive"

# 3. 为新会话生成紧凑的记忆简报
engram prime

# 4. 检查当前分支相对 main 的改动是否触碰了有效约束
engram check-diff --base main --strict-invariants
```

开启 `--strict-invariants` 后，只要本次变更触碰了有效约束，`engram check-diff` 就会列出对应记录并返回退出码 `3`，方便直接接入 pre-commit 钩子或 CI：

```text
## Engram Diff Guard (branch=main, files=29, symbols=95, governing=2)
Changed files: database/dbcore/dbcore.go, internal/plugin/install.go, ...
Touched symbols: zipDirectoryExcluding, unzipToDirWithLimits, InstallZip, ...

### Invariants (MUST PRESERVE) (1)
- [INVARIANT | mem_23ac78938e4c | stale: 1 commits / 312 lines changed since anchor]
  备份恢复时严禁绕过压缩包体积上限与符号链接校验
  Anchor: paths=[database/dbcore/dbcore.go] commit=c7459ee symbols=[zipDirectoryExcluding]

check-diff: 1 governing invariant(s) matched (strict mode)
```

## 常用命令

| 命令 | 用途 |
| :--- | :--- |
| `engram init` | 初始化或查看当前仓库的记忆库 |
| `engram record` | 新增 `decision`、`pitfall`、`invariant` 或 `dead_end`，自动绑定提交与符号 |
| `engram prime` | 生成带 token 预算的会话启动简报 |
| `engram search <关键词>` | 按关键词、路径、符号和关联关系检索记忆 |
| `engram recall` | 按类型、路径、符号、标签或 `--as-of` 历史时间筛选记忆 |
| `engram timeline` | 查看某条记忆前后或指定时间段内的记录 |
| `engram show <id...>` | 查看单条或多条记忆的完整内容、漂移状态和关联边 |
| `engram link <from> <rel> <to>` | 建立记录关联（`supersedes`、`relates_to`、`depends_on`、`contradicts`、`derived_from`） |
| `engram check-diff` | 检查暂存区或分支 diff 命中的约束和踩坑记录 |
| `engram audit` / `verify` | 巡检已漂移的记忆，确认代码无误后刷新锚点 |
| `engram consolidate` | 查找已合入分支的废弃记录和近似重复条目（加 `--apply` 执行清理） |
| `engram sync push\|pull` | 通过 `refs/notes/engram`（默认）或 `.engram/ledger.jsonl`（`--ledger`）同步 |
| `engram doctor [--fix]` | 检查数据库完整性、文件权限、索引一致性和敏感信息残留 |

## MCP 接入

直接打印当前仓库可用的 MCP 配置：

```bash
engram mcp-config
```

生成常见 AI 助手或 Git 的生命周期钩子配置：

```bash
engram hook agent claude   # 也支持 agy、cursor、codex、git
```

更多 Claude Code、Cursor、Codex、Antigravity 和 GitHub Actions 接入示例见 [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)。

## 配置说明

`engram` 默认完全离线运行，内置本地文本向量检索。如果希望接入本地 Ollama 或兼容 OpenAI 的 `/v1/embeddings` 接口，可设置以下环境变量（接口不可达时会自动回退到本地离线模式）：

| 环境变量 | 说明 |
| :--- | :--- |
| `ENGRAM_EMBED_URL` | 向量接口地址（例如 `http://127.0.0.1:11434/v1/embeddings`） |
| `ENGRAM_EMBED_MODEL` | 模型名称（例如 `nomic-embed-text`） |
| `ENGRAM_EMBED_API_KEY` | 远程接口可选的 Bearer 密钥 |

任意子命令都支持全局参数 `--repo <目录>` 与 `--db <路径>`，用来显式指定仓库和数据库文件位置。

## 安全与权限边界

- **密钥防火墙**：PEM、PGP、age、PuTTY 私钥即使加 `--redact` 也会直接拒写；常见云平台 Token、带密码的数据库连接串和环境变量赋值默认拦截，显式传 `--redact` 时自动脱敏。
- **最小文件权限**：默认托管目录权限为 `0700`，数据库文件、SQLite 伴生文件（`-wal`/`-shm`）以及 `export --out` 导出文件权限均为 `0600`。
- **仓库隔离**：每条记录按仓库身份严格分区，MCP 服务会拒绝相对路径以及跨仓库的数据库路径覆盖。

## 本地开发

```bash
make check   # 运行 gofmt、go vet、CGO_ENABLED=0 编译、go test -race 和 staticcheck
make build   # 构建静态二进制 ./dist/engram
```

存储与检索设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
