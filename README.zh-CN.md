[English](README.md) | 简体中文

# SSH Manager (Codex 插件)

基于 `agy-ssh` 架构改编的 Codex SSH 服务器管理插件：持久化 Shell 会话 + 13 个 MCP 工具 + 可内嵌到 Codex 的交互式看板（MCP App，也支持浏览器直连）。

![dashboard](docs/panel-preview.png)

## 核心特性

- **持久化 Shell 会话**：`ssh2` 长连接 + 交互式 shell stream，跨命令保留 `cwd` / 环境变量，15s keepalive 掉线自动重连；点击服务器即自动连接并复用会话
- **精简高效的 MCP 工具**：13 个 `ssh_*` 工具，支持会话短别名与批量只读命令；输出默认精简（stdout + 退出码），`verbose: true` 展开排障字段
- **MCP App 交互式看板**：支持在 Codex 对话中以 `inline` / `fullscreen` 渲染或从右侧「打开」菜单直达，也可用 `http://127.0.0.1:<port>/` 浏览器打开；自动混排回显 Codex 执行的命令
- **独立服务器清单与加密凭据**：密码使用 AES-256-GCM 加密保存在本机并支持凭据角色复用；需要时可从 `~/.ssh/config` 单次导入
- **长期历史与安全防护**：命令按月追加到 `history-YYYY-MM.jsonl`（按月限容保留）；仅监听 `127.0.0.1`，内置危险命令拦截与审计日志

## 安装

本仓库同时是一个本地插件市场（marketplace）和插件本体：

```powershell
codex plugin marketplace add D:\path\to\codex-ssh-manager
codex plugin add ssh-manager@codex-local
```

验证安装：

```powershell
codex plugin list      # 应看到 ssh-manager installed, enabled
codex mcp list         # 应看到 ssh-manager（由插件提供，cwd 指向插件根）
```

> **必须完全退出并重启 Codex Desktop**（包括托盘 / 后台进程），插件、MCP 工具与 MCP App 资源才会加载。
>
> 不需要再手写 `~/.codex/config.toml` 的 `[mcp_servers.ssh-manager]`；如果之前手写注册过，请用 `codex mcp remove ssh-manager` 删除，避免重复。

### 认证与服务器清单说明

插件只使用自己保存的凭据（密码或显式指定的私钥），**不会**读取 `~/.ssh/config`、回退到 `~/.ssh/id_*` 默认密钥，也不会使用 `SSH_AUTH_SOCK`。首次连接测试成功后会自动加密保存密码；需要导入本机配置时，点击看板右上角「⋯ → 从 ~/.ssh/config 导入」即可（仅导入一次）。

## 快速使用

在 Codex 对话中直接输入：

```text
打开 SSH Manager 看板
列出我配置的 SSH 服务器
在 192.168.1.10 上开启持久化会话
在会话 <session-id> 中执行：cd /tmp && ls -la
执行健康检查：203.0.113.10
```

也可以在浏览器直接打开本地看板：`http://127.0.0.1:18762/`（具体端口以 `sidecars/ssh-panel/port.json` 为准）。

## 文档导航

| 文档 | 说明 |
|------|------|
| [看板与 MCP App](docs/dashboard.md) | 看板功能、Codex 调用回显机制、MCP App 握手与已知问题规避 |
| [MCP 工具与协议](docs/mcp-tools.md) | 13 个 `ssh_*` 工具清单、精简输出原则、短别名与批量只读实测 |
| [架构与开发指南](docs/development.md) | 系统架构、数据目录、本地调试与 `agy-ssh` 差异对比 |

## License

MIT，基于 `richuff/agy-ssh` 架构改编。
