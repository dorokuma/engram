# AGENTS.md

档位：L2

Git 原生的 Coding Agent 跨会话活体记忆与架构决策引擎（CLI / MCP Server / Git Hooks）。

## 检查
- 唯一检查入口：`make check`（覆盖 `gofmt -l .`、`go vet ./...`、`CGO_ENABLED=0 go build`、`go test -race -count=1 ./...`、`staticcheck ./...`）。

## 铁律
- 纯 Go 无 CGO 依赖：SQLite 统一采用 `modernc.org/sqlite`，保持 `CGO_ENABLED=0` 单静态二进制可移植分发。
- 凭据零落盘红线：写入、导入或导出任何记忆条目（Summary、Detail、Tags、Symbols、PathGlobs、SymbolAnchors、Edge Note、JSONL、Git Notes）前必须经过 `internal/redact` 密钥防火墙；PEM 私钥永不入库，高置信度 Provider Token 严禁被占位符白名单绕过。
- Git 锚定与作用域隔离：记忆库存放于 `<git-common-dir>/engram/engram.db`（目录 `0700`、文件 `0600`）以支持多 worktree 共享，同时按 `repo_id` 跨仓库硬隔离；未提交空仓库在首次提交后须自动迁移至 root-commit 规范 `repo_id`。
- Token 预算克制：MCP 仅暴露单工具 `engram(action=...)`，召回严格遵守 `max_tokens` 预算截断并标注实时 Git 漂移状态。
- 测试隔离：所有单测必须使用 `t.TempDir()` 与临时 Git 仓库，严禁读写宿主机真实记忆库或用户全局配置。
- 笔记模式：`.agents/notes/` 采用白名单模式（默认 gitignore，脱敏后的结论性设计笔记用 `git add -f` 入库）。
- 远端与开源门禁：规划为公开开源项目（预留 `dorokuma/engram`），当前处于纯本地代码打磨期：达到稳定实测可用且完成高水准 `README.md` 与项目首页设计前，未经用户明确指令严禁创建或推送 GitHub 远端及发版。
- 全局工作树与门禁流程按 `SYSTEM.md` §4 执行。
