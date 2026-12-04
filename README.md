English | [简体中文](README.zh-CN.md)

# SSH Manager (Codex Plugin)

A Codex SSH server management plugin adapted from the `agy-ssh` architecture: persistent shell
sessions, 13 MCP tools, and an interactive dashboard embedded in Codex (MCP App, also accessible
directly in a browser).

![dashboard](docs/panel-preview.png)

## Highlights

- **Persistent shell sessions**: long-lived `ssh2` connections with an interactive shell stream; `cwd` and environment variables survive across commands; 15s keepalive with automatic reconnect; clicking a server connects and reuses its session.
- **Lean MCP tools**: 13 `ssh_*` tools with short session aliases and batch read-only commands; output is compact by default (stdout + exit code), and `verbose: true` expands diagnostic fields.
- **Interactive MCP App dashboard**: renders inline or fullscreen in a Codex conversation, can be opened from the right-side "Open" menu, or opened in a browser at `http://127.0.0.1:<port>/`; Codex-executed commands are echoed in the timeline.
- **Independent server list and encrypted credentials**: passwords are encrypted locally with AES-256-GCM and can be reused across credentials; optional one-time import from `~/.ssh/config`.
- **Long-term history and safety**: commands are appended monthly to `history-YYYY-MM.jsonl` (bounded per month); the server listens only on `127.0.0.1` and includes dangerous-command blocking and an audit log.

## Install

This repository is both a local plugin marketplace and the plugin itself:

```powershell
codex plugin marketplace add path\to\codex-ssh-manager
codex plugin add ssh-manager@codex-local
```

Verify the installation:

```powershell
codex plugin list      # should show ssh-manager installed, enabled
codex mcp list         # should show ssh-manager (provided by the plugin, cwd at the plugin root)
```

> **Fully quit and restart Codex Desktop** (including tray/background processes) so the plugin,
> MCP tools, and MCP App resources are loaded.
>
> You no longer need to hand-write `[mcp_servers.ssh-manager]` in `~/.codex/config.toml`; if you
> registered it manually before, remove it with `codex mcp remove ssh-manager` to avoid duplicates.

### Authentication and server list

The plugin uses only its own stored credentials (passwords or explicitly configured private keys).
It does **not** read `~/.ssh/config`, fall back to `~/.ssh/id_*` default keys, or use `SSH_AUTH_SOCK`.
A password is encrypted and saved automatically after the first successful connection test. To
import local configuration, use "⋯ → Import from ~/.ssh/config" in the top-right of the dashboard
(one-time import).

## Quick start

Type directly in a Codex conversation:

```text
Open the SSH Manager dashboard
List my configured SSH servers
Open a persistent session on 192.168.1.10
Run in session <session-id>: cd /tmp && ls -la
Run a health check on 203.0.113.10
```

You can also open the local dashboard directly in a browser: `http://127.0.0.1:18762/` (the actual
port is in `sidecars/ssh-panel/port.json`).

## Documentation

| Document | Description |
|---|---|
| [Dashboard and MCP App](docs/dashboard.md) | Dashboard features, Codex command echo, MCP App handshake, and known workarounds |
| [MCP tools and protocol](docs/mcp-tools.md) | The 13 `ssh_*` tools, compact output principles, short aliases, and batch read-only usage |
| [Architecture and development](docs/development.md) | System architecture, data directory, local debugging, and differences from `agy-ssh` |

## License

MIT, adapted from the `richuff/agy-ssh` architecture.
