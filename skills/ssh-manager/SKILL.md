---
name: ssh-manager
description: Manage SSH servers, run remote commands, keep persistent shell sessions, and open the interactive SSH dashboard inside Codex. Use when the user asks to list SSH servers, run a command over SSH, open or close a persistent session, check server health, view SSH command history, or open the SSH dashboard/panel/sidebar.
---

# SSH Manager

Use the `ssh_*` MCP tools to work with the servers configured in the SSH Manager
dashboard. The plugin keeps its own server list and its own credentials: servers
are added with a dedicated form (name, group, host, port, user, password or saved
credential), and `~/.ssh/config` is read only when the user explicitly clicks
"从 ~/.ssh/config 导入" — never on startup. There is no fallback to
`~/.ssh/id_*` default keys or `SSH_AUTH_SOCK`; a server without a stored
credential returns a clear "no credential" error.

## Tools

| Tool | When to use |
|------|-------------|
| `ssh_open_dashboard` | Open the interactive dashboard as an MCP App inside Codex (`inline` or `fullscreen`) |
| `ssh_list_servers` | Show configured servers (name, host, user, port, auth type) |
| `ssh_health_check` | Check whether a server is reachable (`detailed: true` returns stdout/stderr) |
| `ssh_session_start` | Open a long-lived shell; returns a short `alias` (s1, s2…) plus the full id |
| `ssh_session_send` | Run a command in a session by **alias**; cwd and env are preserved |
| `ssh_session_list` | List active sessions with alias, state, cwd, command count and idle time |
| `ssh_session_close` | Close one session (alias or id), or pass `all` |
| `ssh_execute` | Run a one-shot command without creating a session |
| `ssh_batch` | Run several **read-only** commands in one call, each with its own exit code |
| `ssh_connection_status` | Inspect / reconnect / disconnect / clean up the connection pool |
| `ssh_history` | Read persistent command history, including earlier Codex tool calls |
| `ssh_upload` / `ssh_download` | SFTP file transfer (`{ server, localPath, remotePath }` / `{ server, remotePath, localPath }`) |

### Prefer aliases over long ids

`ssh_session_start` returns `alias` (e.g. `s1`). Always pass that alias to
`ssh_session_send` / `ssh_session_close` instead of the long
`session-1796106209087-a3csh5` id. A custom alias can be set at start time via
`alias: "prod"`. Resolution order is: full id → alias → unique prefix.

### Compact output by default

`content` and `structuredContent` never repeat the same body: command output
lives only in `content` (raw stdout, no JSON quoting or `\n` escaping), while
`structuredContent` carries only metadata that the text does not already convey.

On success `ssh_execute` / `ssh_session_send` return just stdout plus
`{"exitCode": 0}`. Failures automatically add `ok`, `duration` and an
`[exit N]` trailer in the text. Pass `verbose: true` when debugging to also get
`cwd` and `duration`. For very large outputs, pass `maxOutputChars` (default 6000,
clamped 500–50000) to cap the returned stdout/stderr.

### Batch read-only commands

Use `ssh_batch` instead of several `ssh_execute` calls when you need a few
independent inspections: one connection, one round trip, and a per-command
`exitCode` so you can tell exactly which one failed.

```json
{"server":"prod-01","commands":["whoami","df -h /","ls /nonexistent"]}
```

Text lists each command as `[n] exit C` followed by its output; failures indent
their stderr. `structuredContent` only adds `{total, failed, codes}` — it does
not repeat the commands or their output. Writes are rejected (`rm`, `mv`, `cp`,
`>` redirection, `git commit`, `sudo`, …) and the error names the offending
indexes. Max 50 commands per call.

## Dashboard (MCP App)

When the user asks for the SSH dashboard, panel, board or sidebar view, call
`ssh_open_dashboard`. It renders `ui://ssh-manager/dashboard.html` inline. Pass
`mode: "fullscreen"` (recommended default) to open it in the Codex side panel;
inside the dashboard the `⤢` button can request fullscreen again.

Every command you run through these tools is mirrored into the dashboard
terminal with a `Codex` badge, so the user watches the same command/output flow
in the panel. The panel keeps the most recent 100 such entries.

The tool is also registered as a `thread` entrypoint, so after Codex restarts
the dashboard appears as `SSH Manager` in the right-side panel's "Open" menu.
Users can open it there directly, without sending a message first.

The same dashboard is also served at `http://127.0.0.1:<port>/` for opening in a
plain browser; the tool result includes that URL.

> Known host bug: Codex `26.1120.6357`'s `createAppHost` throws
> `Connection for host ID local not found` when the `local` connection isn't
> registered yet, which crashes the main process. If the user hits that dialog,
> set `CODEX_SSH_NO_APP=1` in the MCP server's environment — the plugin then
> stops advertising `ui://` resources and only returns the URL.

The dashboard talks to the same local backend over HTTP, so servers, sessions,
terminal and history stay in sync with these MCP tools. Do not try to scrape the
dashboard HTML for data — use the tools above instead.

## Behavior

- Prefer `ssh_session_start` + `ssh_session_send` when the user needs multiple
  related commands, or wants `cd` / environment changes to persist. Reuse the
  returned alias rather than starting a new session each time.
- Use `ssh_execute` for a single independent command, and `ssh_batch` for several
  independent read-only checks.
- Never invent server names: call `ssh_list_servers` first.
- Results carry `exitCode`; on failure `stderr` and `duration` are included
  automatically. Report failures from `exitCode`/`stderr`, not from `ok` alone.
- Commands matching destructive patterns (`rm -rf /`, `mkfs`, `shutdown`, ...)
  are blocked by the backend.
- Credentials: the plugin only uses its own stored credential — a password, or a
  private key the user explicitly set. It never reads `~/.ssh/config`, never falls
  back to `~/.ssh/id_*` default keys, and never uses `SSH_AUTH_SOCK`. A server
  without a stored credential fails with a clear "no credential" message.
- Every command run through `ssh_execute` / `ssh_session_send` / `ssh_batch` is
  appended to the long-term history with `source: "codex"` and the tool name.

## Data

- Servers / credentials / audit log: `~/.codex-ssh-manager/`
- Long-term history: `~/.codex-ssh-manager/history-YYYY-MM.jsonl` (append-only, per month)
- Backend port: `sidecars/ssh-panel/port.json` (default `18762`, loopback only)
