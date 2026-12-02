# MCP 工具与协议设计

插件提供 13 个 `ssh_*` 工具，可在 Codex 对话中直接调用。

## 工具列表

| 工具 | 参数 | 说明 |
|------|------|------|
| `ssh_open_dashboard` | `mode?`（`inline` / `fullscreen`） | 在 Codex 中打开交互式看板（MCP App） |
| `ssh_list_servers` | - | 列出服务器 |
| `ssh_session_start` | `server`, `name?`, `alias?` | 开启持久化会话，返回短别名（如 `s1`） |
| `ssh_session_send` | `session`, `command`, `timeout?`, `verbose?`, `maxOutputChars?` | 会话内执行命令（保留 cwd）；`session` 可用别名 |
| `ssh_session_list` | `server?` | 列出活跃会话（含别名） |
| `ssh_session_close` | `session`（别名 / id / `all`） | 关闭会话 |
| `ssh_execute` | `server`, `command`, `cwd?`, `timeout?`, `verbose?`, `maxOutputChars?` | 一次性执行 |
| `ssh_batch` | `server`, `commands[]`, `cwd?`, `timeout?`, `verbose?`, `maxOutputChars?` | 批量只读命令，各自返回退出码 |
| `ssh_connection_status` | `action` | 连接池管理 |
| `ssh_health_check` | `server`, `detailed?` | 健康检查 |
| `ssh_history` | `limit?`, `server?`, `search?`, `success?` | 长期命令历史（含 Codex 调用记录） |
| `ssh_upload` | `server`, `localPath`, `remotePath` | 上传（精简版未启用） |
| `ssh_download` | `server`, `remotePath`, `localPath` | 下载（精简版未启用） |

## 精简输出与排障模式

**核心原则：`content` 与 `structuredContent` 不重复正文。** 命令输出只出现在 `content`（原始 stdout，无 JSON 转义），`structuredContent` 只放文本里没有的元数据。

命令类工具（`ssh_execute`、`ssh_session_send`）默认走**精简模式**：

```json
{"content":[{"type":"text","text":"one\n"}],"structuredContent":{"exitCode":0}}
```

- 失败时自动升级：附带 `ok`、`duration`，文本末尾追加 `[exit N]`
- `verbose: true` 才补 `duration` / `cwd`（`stderr` 始终在文本里）
- `maxOutputChars` 控制单次返回的 stdout/stderr 字符上限（默认 6000，clamp 到 500–50000），超长时保留头部与尾部并标注截断量

对于「文本本身就是载荷」的工具（`ssh_list_servers`、`ssh_health_check`、`ssh_open_dashboard` 等），`structuredContent` 直接省略 —— 否则同一份内容要说两遍。

## 会话短别名

`ssh_session_start` 返回短别名，后续 `ssh_session_send` / `ssh_session_close` 直接用别名即可，不必再传 `session-1796106209087-a3csh5` 这种长 id：

```json
// 请求
{"name":"ssh_session_start","arguments":{"server":"prod-01"}}
// 文本只有一行：s1 · prod-01 · /home/deploy
// structuredContent 里保留完整 id 备用
```

也支持自定义别名：`{"server":"prod-01","alias":"prod"}`。
解析顺序：完整 id → 短别名 → 唯一前缀匹配。别名在会话关闭后释放并可复用。

## 批量只读命令

`ssh_batch` 一次调用跑多条只读命令，便于判断哪条失败：

```json
{"name":"ssh_batch","arguments":{"server":"prod-01",
  "commands":["whoami","df -h /","ls /nonexistent"]}}
```

返回的文本逐条给序号、退出码和输出，失败项缩进带 stderr：

```text
[1] exit 0
deploy
[2] exit 0
Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        99G   42G   52G  45% /
[3] exit 2
    ls: cannot access '/nonexistent': No such file or directory
```

`structuredContent` 只给 `{total, failed, codes:[...]}` —— 退出码数组足够定位失败项，`command` / `stdout` 不再重复。`verbose: true` 时换成 `results: [{i, exitCode, duration}]`。

后端会拒绝写操作（`rm`、`mv`、`cp`、`>` 重定向、`git commit`、`sudo` 等），并明确指出被拦截的是第几条。一次最多 50 条。

### 实测开销（3 条短命令）

| 方式 | 字符 | 约 token |
|------|------|----------|
| `ssh_batch` 一次 | 183 | ~46 |
| `ssh_execute` × 3 | 341 | ~86 |

命令越短越多，批量就越划算；命令很长（输出占大头）时两者趋近，此时批量的收益主要是**少两次往返**。
