<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="engram：锚定在 Git 上的记忆星图，合入前亮出铁律" src="assets/hero-dark.svg" width="100%">
</picture>

<p align="center"><strong>锚定在 Git 提交与代码符号上的本地记忆库和 PR 变更守卫，帮助 AI 编程助手记住关键决策、避免重复犯错。</strong></p>

[English](README.md) · **简体中文**

[核心功能](#核心功能) · [安装](#安装) · [快速开始](#快速开始) · [变更守卫](#变更守卫) · [常用命令](#常用命令) · [MCP 接入](#mcp-接入) · [配置说明](#配置说明) · [安全与权限边界](#安全与权限边界) · [本地开发](#本地开发)

</div>

`engram` 把项目里的架构决策、缺陷经验、关键约束和失败尝试保存在仓库本地的 `<git-common-dir>/engram/engram.db`。每条记忆都绑定它诞生的提交、文件路径和代码符号；AI 助手开启新会话时拿到一份精简简报，不必反复读取冗长的静态提示词，分支改动也能在合入前对照仍然生效的规则过一遍。

## 核心功能

| 特性 | 作用 |
| :--- | :--- |
| **多 worktree 共享存储** | 同一仓库下的所有 worktree 共用一份本地 SQLite 数据库。需要团队协作时，可通过 Git notes（`refs/notes/engram`）或仓库内的 `.engram/ledger.jsonl` 同步。 |
| **记忆鲜度与符号漂移** | 持续跟踪锚定文件的改动和函数声明变化（Go、TypeScript、JavaScript、Python、Rust、Shell），相关代码被改写后自动把记忆标成 `aging` 或 `stale`。 |
| **合入前的变更守卫** | `engram check-diff` 读取暂存区改动或分支差异，解析涉及的文件和符号，列出所有生效的 `invariant` 与 `pitfall`。 |
| **分层按需加载** | 先用 `prime` 拿到紧凑索引，再用 `timeline` 看相邻记录，最后只对目标 ID 执行 `show` 展开全文。 |
| **时间回溯、有向边与密钥拦截** | 过时决策用取代关系代替覆盖，`--as-of` 可还原任意日期的有效记忆，记录之间用有向边关联。写入、关联、导入、导出和同步的数据都要先过一遍密钥扫描。 |
| **单工具 MCP 服务** | 全部记忆操作收进单个 `engram(action=...)` 工具，另提供原生 MCP Resources（`engram://prime`、`engram://status`、`engram://audit`）和 Prompts（`review-diff`、`capture-learning`）。 |

## 记忆类型

| 类型 | 记录什么 | 什么时候用 |
| :--- | :--- | :--- |
| `invariant` | 代码绝不能违反的规则 | 某次改动可能悄悄突破上限或绕过安全检查 |
| `pitfall` | 已经踩过一次的坑 | 同一个陷阱可能在重构时再次出现 |
| `decision` | 选定的方案和它胜出的原因 | 你在几个可行选项之间做过取舍 |
| `dead_end` | 试过但已经放弃的思路 | 下个月可能有人再提同一个主意 |

<sub>图例：琥珀色盾牌表示 `invariant`，珊瑚色三角表示 `pitfall`，紫罗兰色菱形表示 `decision`，灰紫色六边形表示 `dead_end`。</sub>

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

## 变更守卫

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guard-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/guard-light.svg">
  <img alt="engram check-diff 流程：暂存区或分支差异、涉及的文件与符号、命中生效的约束与风险，通过返回 0，严格模式下拦截返回 3；记忆鲜度分为 fresh、aging、stale" src="assets/guard-dark.svg" width="100%">
</picture>

`engram check-diff` 读取暂存区改动（`--staged`）或分支差异（`--base main`），解析本次变更涉及的文件和符号，列出所有生效的 `invariant` 与 `pitfall`。加上 `--strict-invariants` 后，只要命中生效的约束就返回退出码 `3`，可以直接接进 pre-commit 钩子或 CI：

```bash
engram check-diff --staged --strict-invariants     # pre-commit 钩子
engram check-diff --base main --strict-invariants  # PR 检查
```

一次严格分支检查的真实输出：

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

记忆会跟着它指向的代码一起老化。`engram audit` 按 `fresh`、`aging`、`stale` 报告漂移情况，确认代码无误后用 `engram verify <id>` 刷新锚点。整个过程中旧记录不会被覆盖：新的决策取代旧决策，`--as-of` 可以还原任意日期当时生效的记忆。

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
| `engram check-diff` | 检查暂存区或分支变更命中的约束与风险记录 |
| `engram audit` / `verify` | 巡检已漂移的记忆，确认代码无误后刷新锚点 |
| `engram consolidate` | 查找已合入分支的废弃记录和近似重复条目（传入 `--apply` 执行清理） |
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

任意子命令均支持全局参数 `--repo <目录>` 与 `--db <路径>`，用于显式指定仓库与数据库路径。

## 安全与权限边界

- **密钥防火墙**：PEM、PGP、age、PuTTY 私钥即使传入 `--redact` 也会直接拒绝写入；常见平台 Token、包含密码的数据库连接串和凭据赋值默认拦截，显式传入 `--redact` 时自动脱敏。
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
