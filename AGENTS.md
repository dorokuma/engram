# AGENTS.md

档位：L2

Git 原生的 Coding Agent 跨会话活体记忆与架构决策引擎（CLI / MCP Server / Git Hooks）。

## 检查
- 唯一检查入口：`make check`（覆盖 `gofmt -l .`、`go vet ./...`、`CGO_ENABLED=0 go build`、`go test -race -count=1 ./...`）。

## 铁律
- 纯 Go 无 CGO 依赖：SQLite 统一采用 `modernc.org/sqlite`，保持 `CGO_ENABLED=0` 单静态二进制可移植分发。
- 凭据零落盘红线：写入或索引任何记忆条目（Diff、终端摘要、ADR、踩坑记录）前必须经过密钥/Token 脱敏守卫；命中高危凭据模式且无法安全掩码时直接拒绝入库。
- Git 锚定与作用域隔离：记忆条目必须绑定仓库身份、分支血统、Commit 与路径前缀，跨仓库查询默认硬隔离，防止上下文串染。
- Token 预算克制：MCP 暴露接口保持精简Schema，按当前活跃路径与相关性动态截断返回，严禁无界倾倒全量历史。
- 测试隔离：所有单测必须使用 `t.TempDir()` 与临时 Git 仓库，严禁读写宿主机真实记忆库或用户全局配置。
- 笔记模式：`.agents/notes/` 采用白名单模式（默认 gitignore，脱敏后的结论性设计笔记用 `git add -f` 入库）。
- 远端与开源门禁：规划为公开开源项目（预留 `dorokuma/engram`），当前处于纯本地代码打磨期：达到稳定实测可用且完成高水准 `README.md` 与项目首页设计前，未经用户明确指令严禁创建或推送 GitHub 远端及发版。
- 全局工作树与门禁流程按 `SYSTEM.md` §4 执行。
