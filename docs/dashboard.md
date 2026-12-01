# 看板与 MCP App

插件通过 MCP App 将交互式看板嵌进 Codex，同时也支持本地浏览器直连。

## 打开方式

- **右侧「打开」菜单**：重启 Codex 后，右侧面板的「打开」菜单会多出 `SSH Manager` 一项，点击即可把看板作为标签页直接打开，无需先发消息。
- **对话触发**：让 Codex 调用 `ssh_open_dashboard`，看板会以 `inline` 或 `fullscreen` 方式渲染。
- **切换全屏**：看板右上角 `⤢` 按钮可切到 `fullscreen`（Codex 右侧标签页，即侧边栏形态）。
- **浏览器直连**：同一后端可直接通过浏览器访问（此时 `window.parent === window`，桥接逻辑自动跳过）：

```text
[http://127.0.0.1:18763/](http://127.0.0.1:18763/)      # 端口以 sidecars/ssh-panel/port.json 为准
```

## 看板功能

- **服务器列表**：按分组展示，支持搜索、添加 / 编辑 / 删除、健康检查（单台或全部）。
- **添加服务器**：配置名称、分组、主机、端口、SSH 用户名、密码（可选）或已保存凭据；添加后立即测试连接。
- **持久化会话**：点击服务器即自动连接并复用已有会话；连接中显示「连接中…」，失败显示「未连接 · 点击连接」可重试；重复点击不会创建多余会话；「＋ 新会话」可另开新会话。
- **终端排版**：按 Linux 排版显示（`user@host:cwd$ 命令` 回显 + 原样输出，等宽对齐、保留制表符）。
- **Codex 调用回显**：GPT 在对话里执行过的命令与结果会自动出现在终端里，带 `Codex` 标记，与页面自身操作混排（最多保留最近 **100 条**）。
- **命令历史**：长期保存，点击回填输入框，`↑` / `↓` 翻阅；会标记命令来自「面板」还是「Codex」。
- **登录凭据**：按服务器保存用户名 / 密码 / 私钥路径，密码使用 AES-256-GCM 加密存储。

## Codex 调用回显机制

后端用一个 100 条的环形队列记录 MCP 侧命令（`GET /api/console`，支持 `?since=<seq>` 增量拉取）：

- `ssh_execute` → 一条 `exec` 记录
- `ssh_session_send` → 一条 `session` 记录（带会话别名）
- `ssh_batch` → 每条命令一条 `batch` 记录（带 `batchIndex` / `batchSize`）
- `ssh_session_start` → 一条 `connect` 记录

页面每 2 秒增量轮询，将新记录追加为终端条目并打上 `Codex` 徽标。页面自己发起的操作走 `source: "panel"`，不会重复回显。环形队列仅存内存，重启后清空；长期留存请查询 `history-YYYY-MM.jsonl`。

> 后端只监听 `127.0.0.1`，不会暴露到局域网；已为 MCP App iframe 增加 CORS / 私有网络预检支持。MCP 工具与看板共用同一个后端进程，会话状态完全一致。

## MCP App 资源实现

- **MCP 资源**：`ui://ssh-manager/dashboard.html`，MIME `text/html;profile=mcp-app`
- **工具入口**：`ssh_open_dashboard` 的 `_meta.ui.resourceUri` 指向该资源，并通过 `_meta["openai/ui"].entrypoints = [{ "type": "thread" }]` 注册为 Codex 面板入口
- **权限声明**：资源 `_meta` 声明 CSP `connectDomains`、`openai/ui.availableDisplayModes` / `preferredDisplayMode` 与回环网络权限
- **通信握手**：前端通过 JSON-RPC 2.0 `postMessage` 完成 `ui/initialize` → `ui/notifications/initialized` 握手，并支持 `ui/request-display-mode` / `ui/notifications/size-changed`
- **API 注入**：看板通过 `window.__SSH_API_BASE__` 注入的地址访问本地后端 API

## 已知问题：内嵌模式可能打崩 Codex 主进程

Codex `26.1120.6357` 的 `createAppHost` 会直接调用 `appServerConnectionRegistry.getConnection("local")`，当 `local` 连接尚未注册时会直接 `throw`，而 IPC 回调没有 try/catch，从而弹出：

```text
A JavaScript error occurred in the main process
Uncaught Exception:
Error: Connection for host ID local not found
    at t2.getConnection (...app.asar:351:20547)
    at eFK.createAppHost (...app.asar:49531)
```

这是宿主侧的缺陷（触发点是 `codex_desktop:create-app-host` 这条 IPC）。遇到时将 `CODEX_SSH_NO_APP=1` 写入该 MCP 服务的环境变量即可退回纯网页模式：不再声明 `ui://` 资源和 `openai/outputTemplate`，`ssh_open_dashboard` 只返回本地访问地址。
