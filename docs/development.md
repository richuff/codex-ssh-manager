# 架构与开发指南

## 系统架构

```text
Codex 对话 / MCP App iframe       浏览器看板
   │ MCP stdio JSON-RPC        │ HTTP (CORS, loopback only)
   ▼                           ▼
mcp-server.mjs ──HTTP──▶ sidecars/ssh-panel/server.mjs (127.0.0.1:18762)
                              │ ssh2 长连接 × N
                              ▼
                         远程 SSH 服务器
```

- 端口默认 **18762**（18761 被 Antigravity / `agy-ssh` 占用），实际端口以 `sidecars/ssh-panel/port.json` 为准，MCP 进程自动读取。
- 数据目录：`~/.codex-ssh-manager/`
  - `servers.json`：服务器配置（含 `group`、`credentialId`）
  - `credentials.json`：加密后的凭据角色
  - `history-YYYY-MM.jsonl`：按月追加的命令历史，按月限容（每月 5000 条、保留 12 个月，启动与每小时裁剪）
  - `audit.log`：服务器 / 凭据 / 命令审计日志（保留最近 5MB，启动与每小时裁剪）
- 旧版 `history.json` 会在首次启动时自动迁移为按月文件，并重命名为 `history.json.migrated`。

## 历史记录

每次通过看板或 Codex MCP 工具（`ssh_execute`、`ssh_session_send`）执行命令，都会追加一条 JSON 记录：

```json
{"at":1796000000000,"server":"prod-01","command":"ls -la","cwd":"/srv","ok":true,"code":0,"duration":38,"source":"codex","tool":"ssh_execute"}
```

- `source` 区分 `panel`（看板）和 `codex`（MCP 工具调用），面板历史中会显示来源。
- 文件按自然月拆分，只追加不覆盖；重启、升级插件都不会丢失。
- `GET /api/history` 支持 `limit`、`server`、`search`、`success`、`source`、`since`、`offset` 参数。
- MCP 工具 `ssh_history` 直接读取这些长期文件。

## 本地开发

```bash
cd D:\path\to\codex-ssh-manager
npm install                          # 安装 ssh2
node sidecars/ssh-panel/server.mjs   # 手动启动面板
node test-mcp.mjs                    # MCP 端到端测试
```

插件会被复制到 `~/.codex/plugins/cache/codex-local/ssh-manager/<version>/`。修改源码后重新安装以刷新缓存：

```powershell
codex plugin remove ssh-manager@codex-local
codex plugin add ssh-manager@codex-local
```

`.mcp.json` 使用 `cwd: "."` 与相对 `args`，Codex 会将其解析为**已安装插件根**，因此不要写死绝对路径。

## 目录结构

```text
codex-ssh-manager/
├── plugin.json / .codex-plugin/plugin.json   Codex 插件清单
├── mcp-server.mjs                            MCP stdio 服务端 + MCP App 资源
├── .mcp.json                                 MCP 声明（由插件加载，cwd 指向插件根）
├── .agents/plugins/marketplace.json          本地插件市场定义（codex-local）
├── sidecars/ssh-panel/
│   ├── server.mjs                            本地 HTTP API + ssh2 会话池
│   ├── panel.html                            看板 UI（MCP App / 浏览器共用）
│   ├── sidecar.json                          sidecar 配置
│   └── port.json                             运行时端口文件
├── skills/ssh-manager/SKILL.md               技能提示词
├── docs/                                     专题文档与预览图
├── test-mcp.mjs                              MCP 测试客户端
└── package.json
```

## 与 agy-ssh 差异

| | agy-ssh | codex-ssh-manager |
|--|---------|-------------------|
| 宿主 | Antigravity | Codex |
| 端口 | 18761 | 18762 |
| 数据目录 | `~/.agy-ssh` | `~/.codex-ssh-manager` |
| 注册方式 | gemini mcp_config.json | 插件 + `.mcp.json`（marketplace 安装） |
| 看板 | `panel.js` 经 CDP 注入 Antigravity 侧边栏 | MCP App 内嵌（inline / fullscreen）+ 浏览器 |
