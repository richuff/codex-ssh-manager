#!/usr/bin/env node
/**
 * mcp-server.mjs — codex-ssh-manager MCP 服务端（Stdio JSON-RPC 2.0 协议）
 *
 * 与 Codex 联动：
 * 1. 响应 initialize、tools/list、tools/call、ping 等标准 MCP 请求。
 * 2. 动态读取工具模式并代理请求至本地持久化后端（默认 http://127.0.0.1:18762）。
 * 3. 共享同一进程级长会话池，使 AI 对话中的 MCP 工具调用与面板 Web UI 拥有完全相同的会话上下文与持久状态。
 * 4. 通过 config.toml 的 [mcp_servers.ssh-manager] 注册为 Codex 标准 MCP 工具。
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT_FILE = path.join(__dirname, "sidecars", "ssh-panel", "port.json");
const SERVER_SCRIPT = path.join(__dirname, "sidecars", "ssh-panel", "server.mjs");
const PANEL_FILE = path.join(__dirname, "sidecars", "ssh-panel", "panel.html");
const DASHBOARD_URI = "ui://ssh-manager/dashboard.html";
const DASHBOARD_MIME = "text/html;profile=mcp-app";

// 内嵌 MCP App 开关。
// 部分 Codex 版本（实测 26.1120.6357）在 IPC codex_desktop:create-app-host 里有缺陷：
// createAppHost → appServerConnectionRegistry.getConnection("local") 在 local 连接
// 尚未注册时直接 throw，且 IPC 回调没有 try/catch，会把主进程打崩并弹出
// "A JavaScript error occurred in the main process: Connection for host ID local not found"。
// 默认开启内嵌看板；如果又遇到该崩溃，把 CODEX_SSH_NO_APP=1 设进 MCP 环境即可退回纯网页模式。
const APP_ENABLED = !/^(1|true|yes)$/i.test(String(process.env.CODEX_SSH_NO_APP || "").trim());

// 获取本地 API 服务端口（带 mtime 缓存，避免高频调用重复读盘）
let cachedApiPort = null;
let cachedPortMtime = -1;
// 端口必须是 1-65535 的整数：port.json 内容不可信，非整数会让 dashboardUrl /
// 看板注入脚本生成非法地址，甚至经 JSON.stringify（不转义 <）闭合 <script> 造成注入。
function validPort(p) {
  return Number.isInteger(p) && p > 0 && p <= 65535;
}
function getApiPort() {
  for (const portFile of [PORT_FILE, path.join(__dirname, "port.json")]) {
    try {
      if (fs.existsSync(portFile)) {
        const mtime = fs.statSync(portFile).mtimeMs;
        if (cachedApiPort !== null && mtime === cachedPortMtime) return cachedApiPort;
        const data = JSON.parse(fs.readFileSync(portFile, "utf8"));
        if (data.port) {
          const p = Number(data.port);
          if (validPort(p)) {
            cachedApiPort = p;
            cachedPortMtime = mtime;
            return cachedApiPort;
          }
        }
      }
    } catch (e) {}
  }
  const envPort = Number(process.env.CODEX_SSH_PORT);
  return validPort(envPort) ? envPort : 18762;
}

const MCP_MAX_OUTPUT_CHARS = Math.max(1000, Number(process.env.CODEX_SSH_MCP_MAX_CHARS) || 6000);
// stdio 帧解析上限：单帧 Content-Length 与累积输入缓冲的上限，防止畸形或无分隔的
// 流导致内存无界增长（MCP 消息通常很小，16MB 上限极为宽松）。
const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const MAX_INPUT_BUFFER = 16 * 1024 * 1024;
function clampTimeout(val, def = 30000) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return def;
  return Math.max(1000, Math.min(600000, Math.floor(n)));
}
function clampMaxChars(val) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return MCP_MAX_OUTPUT_CHARS;
  return Math.max(500, Math.min(50000, Math.floor(n)));
}
function cleanMcpOutput(str, maxChars = MCP_MAX_OUTPUT_CHARS) {
  if (!str) return "";
  const cleaned = String(str)
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "")
    .replace(/^\n+|\n+$/g, "");
  if (cleaned.length <= maxChars) return cleaned;
  const head = Math.floor(maxChars * 0.4);
  const tail = maxChars - head;
  return `${cleaned.slice(0, head)}\n...[truncated ${cleaned.length - maxChars} chars]...\n${cleaned.slice(-tail)}`;
}

// 确保后端 HTTP 服务可用；Codex 没有 DSH 的 sidecar 概念，因此由 MCP 进程按需拉起。
let backendEnsurePromise = null;
function ensureBackend() {
  if (backendEnsurePromise) return backendEnsurePromise;
  backendEnsurePromise = (async () => {
    const port = getApiPort();
    // 先探测是否已运行
    const alive = await new Promise((resolve) => {
      const req = http.get({ hostname: "127.0.0.1", port, path: "/api/status", timeout: 1000 }, (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      });
      req.on("error", () => resolve(false));
      req.on("timeout", () => { req.destroy(); resolve(false); });
    });
    if (alive) return;
    // 后端未运行：spawn 一个 detached 后台进程并等待端口就绪
    try {
      const child = spawn(process.execPath, [SERVER_SCRIPT], {
        detached: true,
        stdio: "ignore",
        env: { ...process.env, CODEX_SSH_PORT: String(port) },
      });
      child.unref();
    } catch (e) {
      throw new Error("无法启动 SSH 后端服务: " + e.message);
    }
    // 等待最多 8 秒
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 200));
      const ok = await new Promise((resolve) => {
        const req = http.get({ hostname: "127.0.0.1", port, path: "/api/status", timeout: 500 }, (res) => {
          res.resume();
          resolve(res.statusCode === 200);
        });
        req.on("error", () => resolve(false));
        req.on("timeout", () => { req.destroy(); resolve(false); });
      });
      if (ok) return;
    }
    throw new Error(`SSH 后端服务未能在 ${port} 端口就绪（请检查 ${SERVER_SCRIPT}）`);
  })().catch((err) => {
    // 启动失败时清空缓存，避免后续所有工具调用永久复用同一个 rejected promise；
    // 下次调用会重新尝试拉起后端。
    backendEnsurePromise = null;
    throw err;
  });
  return backendEnsurePromise;
}

// HTTP 请求封装（自动确保后端服务运行）
async function apiRequest(method, pathname, body = null, timeoutMs = 305000) {
  await ensureBackend();
  const port = getApiPort();
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    let timedOut = false;
    const req = http.request({
      hostname: "127.0.0.1",
      port,
      path: pathname,
      method,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...(payload ? { "Content-Length": Buffer.byteLength(payload) } : {}),
      },
      timeout: timeoutMs,
    }, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const parsed = JSON.parse(data || "{}");
          resolve(parsed);
        } catch (e) {
          resolve({ ok: false, error: data || `HTTP ${res.statusCode}` });
        }
      });
    });

    req.on("error", (err) => {
      // 连接级错误（后端进程崩溃/未监听）时清空缓存，下次调用自动重新拉起后端；
      // 超时导致的 abort 不算连接失败，不清空，避免误杀仍在处理的慢命令。
      if (!timedOut) backendEnsurePromise = null;
      reject(new Error(`无法连接 codex-ssh 后端服务 (127.0.0.1:${port})，请先启动面板: ${err.message}`));
    });

    req.on("timeout", () => {
      timedOut = true;
      req.destroy();
      reject(new Error("请求 codex-ssh 后端服务超时（远端命令可能仍在执行）"));
    });

    if (payload) req.write(payload);
    req.end();
  });
}

// 读取工具模式 (带内存缓存，避免高频请求重复扫描磁盘与 JSON 解析)
// 缓存以 schema 目录内文件的「名称 + mtime」为签名，文件变化时自动重建。
let cachedTools = null;
let cachedToolsSig = "";
function schemaDirSignature(dir) {
  try {
    return fs.readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => {
        try { return f + ":" + fs.statSync(path.join(dir, f)).mtimeMs; } catch { return f; }
      })
      .sort()
      .join("|");
  } catch { return ""; }
}
function getToolDefinitions() {
  const schemaDir = path.join(os.homedir(), ".codex", "mcp", "ssh-manager");
  const sig = schemaDirSignature(schemaDir);
  if (cachedTools && cachedTools.length > 0 && cachedToolsSig === sig) return cachedTools;
  const tools = [];

  if (fs.existsSync(schemaDir)) {
    try {
      const files = fs.readdirSync(schemaDir);
      for (const f of files) {
        if (!f.endsWith(".json")) continue;
        try {
          const raw = JSON.parse(fs.readFileSync(path.join(schemaDir, f), "utf8"));
          if (raw.name && raw.parameters) {
            tools.push({
              name: raw.name,
              description: raw.description || "",
              inputSchema: raw.parameters,
            });
          }
        } catch (e) {}
      }
    } catch (e) {}
  }

  // 核心内置工具（与 agy-ssh 保持一致）
  if (tools.length === 0) {
    tools.push(
      {
        name: "ssh_list_servers",
        description: "Lists all SSH servers defined in the loaded configuration.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "ssh_session_start",
        description: "Opens a new persistent interactive shell on the named configured server. Returns a short alias (e.g. 's1') plus the full session id; use the alias in later calls.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Server name from configuration" },
            name: { type: "string", description: "Optional session name for identification" },
            alias: { type: "string", description: "Optional custom short alias; one is generated when omitted" },
          },
          required: ["server"],
        },
      },
      {
        name: "ssh_session_send",
        description: "Runs one command inside an open session, reusing the persisted working directory and environment. Accepts the short alias or the full session id. By default returns only stdout and the exit code; pass verbose:true for stderr, cwd and duration.",
        inputSchema: {
          type: "object",
          properties: {
            session: { type: "string", description: "Short alias (s1) or full session id from ssh_session_start" },
            command: { type: "string", description: "Command to execute in the session" },
            timeout: { type: "number", description: "Command timeout in milliseconds (default: 30000)" },
            verbose: { type: "boolean", description: "Also return stderr, cwd and duration (default false)" },
            maxOutputChars: { type: "number", description: "Max stdout/stderr characters returned (default 6000, clamped 500-50000)" },
          },
          required: ["session", "command"],
        },
      },
      {
        name: "ssh_session_list",
        description: "Lists currently active SSH sessions with their ID, server, state, working directory, command count, age, and idle duration.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Filter by server name" },
          },
        },
      },
      {
        name: "ssh_session_close",
        description: "Terminates an open SSH session. Accepts the short alias or the full session id.",
        inputSchema: {
          type: "object",
          properties: {
            session: { type: "string", description: "Short alias, session id, or 'all' to close every session" },
          },
          required: ["session"],
        },
      },
      {
        name: "ssh_execute",
        description: "Runs a shell command over SSH on a named server. By default returns only stdout and the exit code; pass verbose:true for stderr, cwd and duration.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Server name from configuration" },
            command: { type: "string", description: "Command to execute" },
            cwd: { type: "string", description: "Working directory (optional)" },
            timeout: { type: "number", description: "Timeout in ms" },
            verbose: { type: "boolean", description: "Also return stderr, cwd and duration (default false)" },
            maxOutputChars: { type: "number", description: "Max stdout/stderr characters returned (default 6000, clamped 500-50000)" },
          },
          required: ["server", "command"],
        },
      },
      {
        name: "ssh_batch",
        description: "Runs several READ-ONLY commands on one server in a single call, each with its own exit code, so you can tell exactly which one failed. Write commands (rm, mv, cp, redirection, git commit, sudo, ...) are rejected.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Server name from configuration" },
            commands: {
              type: "array",
              items: { type: "string" },
              description: "Read-only commands to run, in order (max 50)",
            },
            cwd: { type: "string", description: "Working directory applied to every command (optional)" },
            timeout: { type: "number", description: "Per-command timeout in ms" },
            verbose: { type: "boolean", description: "Include stderr and duration for every command" },
            maxOutputChars: { type: "number", description: "Max stdout/stderr characters returned per command (default 6000, clamped 500-50000)" },
          },
          required: ["server", "commands"],
        },
      },
      {
        name: "ssh_connection_status",
        description: "Inspects and manages the pooled SSH connections held by this server process.",
        inputSchema: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["status", "reconnect", "disconnect", "cleanup"] },
            server: { type: "string" },
          },
          required: ["action"],
        },
      },
      {
        name: "ssh_health_check",
        description: "Runs a read-only health check on the named server.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string" },
            detailed: { type: "boolean" },
          },
          required: ["server"],
        },
      },
      {
        name: "ssh_history",
        description: "Returns the persistent SSH command history (stored on disk month by month, survives restarts). Includes commands run from the panel and from Codex MCP tool calls.",
        inputSchema: {
          type: "object",
          properties: {
            limit: { type: "number" },
            server: { type: "string" },
            search: { type: "string" },
            success: { type: "boolean" },
          },
        },
      },
      {
        name: "ssh_upload",
        description: "Uploads a local file to a remote server via SFTP/SCP.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Server name from configuration" },
            localPath: { type: "string", description: "Local file path" },
            remotePath: { type: "string", description: "Remote destination path" },
          },
          required: ["server", "localPath", "remotePath"],
        },
      },
      {
        name: "ssh_download",
        description: "Downloads a remote file to a local path via SFTP/SCP.",
        inputSchema: {
          type: "object",
          properties: {
            server: { type: "string", description: "Server name from configuration" },
            remotePath: { type: "string", description: "Remote file path" },
            localPath: { type: "string", description: "Local destination path" },
          },
          required: ["server", "remotePath", "localPath"],
        },
      }
    );
  }

  // 看板入口：默认注册为 MCP App（可内嵌到 Codex 侧边栏），同时仍可直接用浏览器打开。
  // 若宿主版本有 createAppHost 缺陷，用 CODEX_SSH_NO_APP=1 退回只返回地址。
  if (!tools.some((t) => t.name === "ssh_open_dashboard")) {
    const base = {
      name: "ssh_open_dashboard",
      title: "SSH Manager",
      annotations: { title: "SSH Manager" },
    };
    if (APP_ENABLED) {
      tools.push({
        ...base,
        description:
          "Opens the interactive SSH Manager dashboard inside Codex: server list, persistent sessions, terminal, health checks and command history. Use when the user asks for the SSH dashboard, SSH panel, or a sidebar view of their servers.",
        inputSchema: {
          type: "object",
          properties: {
            mode: {
              type: "string",
              enum: ["inline", "fullscreen"],
              description: "Where to open the dashboard (default: fullscreen, i.e. the Codex side panel).",
            },
          },
        },
        _meta: {
          ui: { resourceUri: DASHBOARD_URI, visibility: ["model", "app"] },
          "openai/ui": {
            preferredModelDisplayMode: "fullscreen",
          },
          "openai/outputTemplate": DASHBOARD_URI,
        },
      });
    } else {
      tools.push({
        ...base,
        description:
          "Returns the local URL of the SSH Manager dashboard (server list, persistent sessions, terminal, health checks, command history). Open it in a browser.",
        inputSchema: { type: "object", properties: {} },
      });
    }
  }

  if (tools.length > 0) {
    cachedTools = tools;
    cachedToolsSig = sig;
  }
  return tools;
}

/* ---------------- MCP App 看板资源 ---------------- */
function dashboardUrl() {
  return `http://127.0.0.1:${getApiPort()}/`;
}

// 把后端地址注入面板，供内嵌 App iframe 访问本机 API
function getDashboardHtml() {
  const html = fs.readFileSync(PANEL_FILE, "utf8");
  const base = `http://127.0.0.1:${getApiPort()}`;
  // JSON.stringify 不转义 <，这里额外把 < 转成 <，防止地址内容破坏 <script> 边界
  const inject = `<script>window.__SSH_API_BASE__=${JSON.stringify(base).replace(/</g, "\\u003c")};</script>`;
  return html.includes("</head>") ? html.replace("</head>", inject + "\n</head>") : inject + html;
}

function dashboardResourceMeta() {
  const port = getApiPort();
  const origin = `http://127.0.0.1:${port}`;
  const altOrigin = `http://localhost:${port}`;
  const connectDomains = [origin, altOrigin];
  return {
    ui: {
      // 看板 iframe 需要访问本机后端 API
      csp: { connectDomains, resourceDomains: connectDomains },
    },
    "openai/ui": {
      // 内嵌 App 在沙箱中运行时需要放行本机回环网络
      permissions: { localNetwork: {}, loopbackNetwork: {} },
      availableDisplayModes: ["inline", "fullscreen"],
      preferredDisplayMode: "fullscreen",
    },
    "openai/widgetCSP": { connect_domains: connectDomains, resource_domains: connectDomains },
    "openai/widgetHeightHint": 760,
    "openai/widgetMinFrameHeight": 480,
  };
}

// 处理具体工具调用
async function handleToolCall(name, args) {
  switch (name) {
    case "ssh_list_servers": {
      const res = await apiRequest("GET", "/api/servers");
      if (!res.ok) throw new Error(res.error || "获取服务器列表失败");
      const list = (res.servers || []).map((s) => ({
        name: s.name,
        host: s.hostname || s.name,
        user: s.user || "",
        port: s.port || 22,
        // 插件只使用自己保存的凭据，不会回退到本机 ~/.ssh 或 ssh-agent
        authType: s.credentialId ? "credential" : (s.identityFile ? "key" : "none"),
        group: s.group || "默认",
        defaultDirectory: "~",
      }));
      return list;
    }

    case "ssh_session_start": {
      const { server: serverName, name: sessionLabel, alias } = args || {};
      if (!serverName) throw new Error("缺少必需参数: server");
      const res = await apiRequest("POST", "/api/sessions/start", {
        server: serverName,
        name: sessionLabel,
        alias,
      });
      if (!res.ok) throw new Error(res.error || "创建会话失败");
      const aliasName = res.alias || res.session;
      return {
        value: {
          alias: aliasName,
          session: res.session,
          server: serverName,
          cwd: res.cwd || "~",
        },
        // 文本只给别名，长 id 留在 structuredContent 里备用
        text: `${aliasName} · ${serverName} · ${res.cwd || "~"}`,
      };
    }

    case "ssh_session_send": {
      const { session, command, timeout, verbose, maxOutputChars } = args || {};
      if (!session) throw new Error("缺少必需参数: session");
      if (!command) throw new Error("缺少必需参数: command");
      const cmdTimeout = clampTimeout(timeout);
      const res = await apiRequest("POST", "/api/sessions/send", {
        session,
        command,
        timeout: cmdTimeout,
        source: "codex",
        tool: "ssh_session_send",
      }, Math.max(305000, cmdTimeout + 20000));
      if (res.error) throw new Error(res.error);
      // 后端同时回传短别名，下次直接用别名即可，不必再查表
      return commandResult({
        tool: "ssh_session_send",
        res,
        verbose: !!verbose,
        maxOutputChars,
        extra: res.alias ? { alias: res.alias } : {},
      });
    }

    case "ssh_session_list": {
      const { server: serverFilter } = args || {};
      const res = await apiRequest("POST", "/api/sessions/list", {
        server: serverFilter || "",
      });
      if (!res.ok) throw new Error(res.error || "获取会话列表失败");
      return res.sessions || [];
    }

    case "ssh_session_close": {
      const { session } = args || {};
      if (!session) throw new Error("缺少必需参数: session");
      const res = await apiRequest("POST", "/api/sessions/close", { session });
      if (!res.ok) throw new Error(res.error || "关闭会话失败");
      return { success: true, closedCount: res.closedCount ?? 1 };
    }

    case "ssh_execute": {
      const { server: serverName, command, cwd, timeout, verbose, maxOutputChars } = args || {};
      if (!serverName) throw new Error("缺少必需参数: server");
      if (!command) throw new Error("缺少必需参数: command");
      const cmdTimeout = clampTimeout(timeout);
      const res = await apiRequest("POST", "/api/exec", {
        server: serverName,
        command,
        cwd: cwd || "",
        timeout: cmdTimeout,
        source: "codex",
        tool: "ssh_execute",
      }, Math.max(305000, cmdTimeout + 20000));
      if (res.error) throw new Error(res.error);
      return commandResult({ tool: "ssh_execute", res, verbose: !!verbose, maxOutputChars });
    }

    case "ssh_batch": {
      const { server: serverName, commands, cwd, timeout, verbose, maxOutputChars } = args || {};
      if (!serverName) throw new Error("缺少必需参数: server");
      if (!Array.isArray(commands) || commands.length === 0) {
        throw new Error("缺少必需参数: commands（只读命令数组）");
      }
      const perCmdTimeout = clampTimeout(timeout);
      const batchHttpTimeout = Math.max(305000, commands.length * perCmdTimeout + 15000);
      const res = await apiRequest("POST", "/api/batch", {
        server: serverName,
        commands: commands.map((c) => String(c)),
        cwd: cwd || "",
        timeout: perCmdTimeout,
        source: "codex",
        tool: "ssh_batch",
      }, batchHttpTimeout);
      if (res.ok === false && res.error) throw new Error(res.error);

      const limit = clampMaxChars(maxOutputChars);
      const rows = (res.results || []).map((x) => ({
        i: x.index + 1,
        ok: x.ok,
        exitCode: x.code ?? (x.ok === false ? -1 : 0),
        stderr: cleanMcpOutput(x.stderr || "", limit),
        duration: x.ms || 0,
      }));

      // 文本：序号 + 退出码 + 输出；失败项缩进带 stderr
      const lines = rows.map((r) => {
        const raw = (res.results || [])[r.i - 1] || {};
        const head = `[${r.i}] exit ${r.exitCode}`;
        const body = cleanMcpOutput(raw.stdout || "", limit).trimEnd();
        const err = (!r.ok || verbose) && r.stderr.trim()
          ? "\n    " + r.stderr.trimEnd().replace(/\n/g, "\n    ")
          : "";
        return body ? `${head}\n${body}${err}` : `${head}${err}`;
      });

      // 结构化只留判读用的紧凑信息：退出码数组，足以定位哪条失败
      // stderr / stdout 都已在文本里，不重复
      const value = verbose
        ? {
            total: rows.length,
            failed: rows.filter((r) => !r.ok).length,
            results: rows.map((r) => ({ i: r.i, exitCode: r.exitCode, duration: r.duration })),
          }
        : {
            total: rows.length,
            failed: rows.filter((r) => !r.ok).length,
            codes: rows.map((r) => r.exitCode),
          };

      return { value, text: lines.join("\n") };
    }

    case "ssh_connection_status": {
      const { action = "status", server: serverName } = args || {};
      const res = await apiRequest("POST", "/api/connection/status", {
        action,
        server: serverName,
      });
      if (!res.ok) throw new Error(res.error || "操作连接池失败");
      return res;
    }

    case "ssh_health_check": {
      const { server: serverName, detailed } = args || {};
      if (!serverName) throw new Error("缺少必需参数: server");
      const res = await apiRequest("POST", "/api/health-check", {
        server: serverName,
        detailed,
      });
      if (!res.ok) throw new Error(res.error || "健康检查执行失败");
      return res;
    }

    case "ssh_history": {
      const { limit = 20, server: serverFilter, search, success } = args || {};
      const n = Math.min(Math.max(Number(limit) || 20, 1), 100);
      const q = new URLSearchParams({ limit: String(n) });
      if (serverFilter) q.set("server", String(serverFilter));
      if (search) q.set("search", String(search));
      if (success !== undefined) q.set("success", String(!!success));
      const res = await apiRequest("GET", "/api/history?" + q.toString());
      if (!res.ok) throw new Error(res.error || "获取历史记录失败");
      // 后端按时间升序返回最近 n 条，这里转成最新优先
      return (res.history || []).slice().reverse();
    }

    case "ssh_upload": {
      const { server: serverName, localPath, remotePath } = args || {};
      if (!serverName || !localPath || !remotePath) throw new Error("缺少必需参数: server, localPath 或 remotePath");
      const res = await apiRequest("POST", "/api/sftp/upload", {
        server: serverName,
        localPath,
        remotePath,
      });
      if (!res.ok) throw new Error(res.error || "SFTP 上传失败");
      return res;
    }

    case "ssh_download": {
      const { server: serverName, remotePath, localPath } = args || {};
      if (!serverName || !remotePath || !localPath) throw new Error("缺少必需参数: server, remotePath 或 localPath");
      const res = await apiRequest("POST", "/api/sftp/download", {
        server: serverName,
        remotePath,
        localPath,
      });
      if (!res.ok) throw new Error(res.error || "SFTP 下载失败");
      return res;
    }

    case "ssh_open_dashboard": {
      const [status, servers] = await Promise.all([
        apiRequest("GET", "/api/status"),
        apiRequest("GET", "/api/servers"),
      ]);
      const list = Array.isArray(servers.servers) ? servers.servers : [];
      const url = dashboardUrl();
      return {
        dashboard: APP_ENABLED,
        message: APP_ENABLED ? "SSH Manager 看板已打开" : "SSH Manager 看板地址：" + url,
        ...(APP_ENABLED ? { mode: (args && args.mode) || "fullscreen" } : {}),
        servers: list.length,
        sessions: status.sessions ?? 0,
        url,
      };
    }

    default:
      throw Object.assign(new Error(`未知工具: ${name}`), { rpcCode: -32602 });
  }
}

// 格式化输出为 MCP 标准响应。
// 关键约束：content 与 structuredContent 不重复正文。
// - 调用方给了 text：正文在 text 里，value 只是元数据 → 两者都给
// - 调用方没给 text：value 本身就是载荷，text 是它的 JSON 渲染 →
//   再给 structuredContent 就是同一份内容说两遍，因此省略
function formatResult(value, meta, text) {
  const hasExplicitText = text != null;
  const result = {
    content: [
      {
        type: "text",
        text: hasExplicitText
          ? String(text)
          : (typeof value === "string" ? value : JSON.stringify(value, null, 2)),
      },
    ],
  };
  const isPlainObject = value && typeof value === "object" && !Array.isArray(value);
  if (hasExplicitText && isPlainObject && Object.keys(value).length > 0) {
    result.structuredContent = value;
  }
  if (meta) result._meta = meta;
  return result;
}

// 命令类结果：正文只走 content，结构化只留元数据
function commandResult({ tool, res, verbose, maxOutputChars, extra = {} }) {
  const exitCode = res.code ?? (res.ok === false ? -1 : 0);
  const ok = res.ok !== undefined ? !!res.ok : exitCode === 0;
  const limit = clampMaxChars(maxOutputChars);
  const stdout = cleanMcpOutput(res.stdout || "", limit);
  const stderr = cleanMcpOutput(res.stderr || "", limit);
  const alias = res.alias ? { alias: res.alias } : {};

  if (!verbose && ok) {
    // 精简 + 成功：正文是 stdout，结构化只剩退出码（调用方最常判读的字段）
    return { value: { exitCode, ...alias }, text: stdout };
  }

  const parts = [];
  if (stdout) parts.push(stdout.replace(/\s+$/, ""));
  if (stderr) parts.push(stderr.replace(/\s+$/, ""));
  if (!ok && exitCode !== 0) parts.push(`[exit ${exitCode}]`);

  return {
    value: {
      ok,
      exitCode,
      ...(res.ms != null ? { duration: res.ms } : {}),
      ...(res.cwd ? { cwd: res.cwd } : {}),
      ...alias,
      ...extra,
    },
    text: parts.join("\n"),
  };
}

// 统一 JSON-RPC 消息处理
async function handleMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  const { id, method, params } = msg;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    // 客户端通知，无需回复
    return;
  }

  if (method === "ping") {
    sendResponse(id, {});
    return;
  }

  if (method === "initialize") {
    sendResponse(id, {
      protocolVersion: "2024-11-05",
      capabilities: {
        tools: { listChanged: false },
        ...(APP_ENABLED ? { resources: { listChanged: false, subscribe: false } } : {}),
      },
      serverInfo: {
        name: "ssh-manager",
        version: "1.1.0",
      },
    });
    return;
  }

  if (method === "tools/list") {
    const tools = getToolDefinitions();
    sendResponse(id, { tools });
    return;
  }

  if (method === "tools/call") {
    const { name, arguments: toolArgs } = params || {};
    try {
      const out = await handleToolCall(name, toolArgs || {});
      // 处理器可返回 { value, text }，让文本走原始 stdout，避免 JSON 转义
      const isWrapped = out && typeof out === "object" && !Array.isArray(out) &&
        Object.prototype.hasOwnProperty.call(out, "value") &&
        Object.prototype.hasOwnProperty.call(out, "text");
      const meta = APP_ENABLED && name === "ssh_open_dashboard"
        ? { ui: { resourceUri: DASHBOARD_URI }, "openai/outputTemplate": DASHBOARD_URI }
        : undefined;
      sendResponse(id, isWrapped
        ? formatResult(out.value, meta, out.text)
        : formatResult(out, meta));
    } catch (err) {
      if (err && err.rpcCode) {
        sendError(id, err.rpcCode, err.message);
      } else {
        sendResponse(id, {
          isError: true,
          content: [{ type: "text", text: "执行错误: " + err.message }],
        });
      }
    }
    return;
  }

  if (method === "resources/list") {
    sendResponse(id, {
      resources: APP_ENABLED
        ? [{
            uri: DASHBOARD_URI,
            name: "ssh-manager-dashboard",
            title: "SSH Manager 看板",
            description: "Interactive SSH server, session, terminal and history dashboard.",
            mimeType: DASHBOARD_MIME,
            _meta: dashboardResourceMeta(),
          }]
        : [],
    });
    return;
  }

  if (method === "resources/templates/list") {
    sendResponse(id, { resourceTemplates: [] });
    return;
  }

  if (method === "resources/read") {
    const uri = (params && params.uri) || "";
    if (!APP_ENABLED || uri !== DASHBOARD_URI) {
      sendError(id, -32602, `未知资源: ${uri}（看板也可用浏览器打开 ${dashboardUrl()}）`);
      return;
    }
    try {
      const html = getDashboardHtml();
      sendResponse(id, {
        contents: [
          {
            uri: DASHBOARD_URI,
            mimeType: DASHBOARD_MIME,
            text: html,
            _meta: dashboardResourceMeta(),
          },
        ],
      });
    } catch (err) {
      sendError(id, -32603, `读取看板资源失败: ${err.message}`);
    }
    return;
  }

  if (method === "prompts/list") {
    sendResponse(id, { prompts: [] });
    return;
  }

  if (method === "logging/setLevel") {
    sendResponse(id, {});
    return;
  }

  // 未知方法
  if (id !== undefined) {
    sendError(id, -32601, `Method not found: ${method}`);
  }
}

function sendResponse(id, result) {
  try {
    const payload = JSON.stringify({ jsonrpc: "2.0", id, result });
    process.stdout.write(payload + "\n");
  } catch {}
}

function sendError(id, code, message) {
  try {
    const payload = JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
    process.stdout.write(payload + "\n");
  } catch {}
}

function dispatchMessage(raw) {
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch (e) {
    sendError(null, -32700, "Parse error: " + e.message);
    return;
  }
  handleMessage(msg).catch((err) => {
    if (msg && msg.id !== undefined) {
      sendError(msg.id, -32603, err?.message || "Internal error");
    }
  });
}

// 标准输入行缓冲流解析
let inputBuffer = "";
process.stdin.setEncoding("utf8");

process.stdin.on("data", (chunk) => {
  inputBuffer += chunk;

  // 累积缓冲超限：判定为畸形/无分隔流，报错并重置，避免内存无界增长
  if (inputBuffer.length > MAX_INPUT_BUFFER) {
    sendError(null, -32700, "输入缓冲区过大，已重置（可能存在畸形或无分隔的帧）");
    inputBuffer = "";
    return;
  }

  // 支持 Content-Length 帧与换行符分隔的 JSON-RPC 消息
  while (true) {
    if (inputBuffer.startsWith("Content-Length:")) {
      const headerEnd = inputBuffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) break;
      const match = inputBuffer.slice(0, headerEnd).match(/Content-Length:\s*(\d+)/i);
      if (!match) {
        inputBuffer = inputBuffer.slice(headerEnd + 4);
        sendError(null, -32700, "Invalid Content-Length header");
        continue;
      }
      const len = parseInt(match[1], 10);
      if (!Number.isFinite(len) || len <= 0 || len > MAX_FRAME_BYTES) {
        // 非法或超大的 Content-Length：丢弃该帧头并报错，避免为超大帧无限等待
        inputBuffer = inputBuffer.slice(headerEnd + 4);
        sendError(null, -32700, "Invalid Content-Length: " + match[1]);
        continue;
      }
      const totalLen = headerEnd + 4 + len;
      if (inputBuffer.length < totalLen) break;
      const body = inputBuffer.slice(headerEnd + 4, totalLen);
      inputBuffer = inputBuffer.slice(totalLen);
      dispatchMessage(body);
    } else {
      const newlineIndex = inputBuffer.indexOf("\n");
      if (newlineIndex === -1) break;
      const line = inputBuffer.slice(0, newlineIndex).trim();
      inputBuffer = inputBuffer.slice(newlineIndex + 1);
      if (line) dispatchMessage(line);
    }
  }
});

process.on("SIGTERM", () => process.exit(0));
process.on("SIGINT", () => process.exit(0));