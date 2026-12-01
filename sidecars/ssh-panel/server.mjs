#!/usr/bin/env node
/**
 * server.mjs — codex-ssh-manager 本地 HTTP 后端
 *
 * 使用 ssh2 库维护长期存活的交互式 Shell 会话：
 *   - 每个会话一条持久 SSH 连接 + 一个 shell stream
 *   - 命令通过 sentinel（退出码标记 + pwd 标记）可靠判定完成，保留 cwd/环境变量
 *   - keepalive 心跳保活，掉线自动重连
 *   - 所有监听仅绑定 127.0.0.1
 *
 * API（与 agy-ssh 兼容）：
 *   GET                    /                     网页看板（panel.html）
 *   GET                    /api/status
 *   GET|POST|PUT|DELETE    /api/servers
 *   POST                   /api/servers/credential   连接成功后保存凭据并关联服务器
 *   GET|POST|DELETE        /api/credentials
 *   POST                   /api/test                 测试服务器连接
 *   POST                   /api/exec
 *   GET                    /api/history              长期历史（支持 limit/server/search/success/source/since/offset）
 *   POST                   /api/sessions/start
 *   POST                   /api/sessions/send
 *   GET|POST               /api/sessions/list
 *   POST                   /api/sessions/close
 *   POST                   /api/connection/status
 *   POST                   /api/health-check
 *   POST                   /api/sftp/upload
 *   POST                   /api/sftp/download
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID,
} from "node:crypto";
import { fileURLToPath } from "node:url";
import ssh2 from "ssh2";

const { Client, utils: ssh2Utils } = ssh2;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// 允许用 CODEX_SSH_DATA_DIR 覆盖数据目录（测试 / 多实例隔离）
const DATA_DIR = process.env.CODEX_SSH_DATA_DIR
  ? path.resolve(process.env.CODEX_SSH_DATA_DIR)
  : path.join(os.homedir(), ".codex-ssh-manager");
const SERVERS_FILE = path.join(DATA_DIR, "servers.json");
const CREDS_FILE = path.join(DATA_DIR, "credentials.json");
const AUDIT_LOG = path.join(DATA_DIR, "audit.log");
// 历史按自然月追加写入，长期保留；旧的 history.json 会在启动时自动迁移一次。
const LEGACY_HISTORY_FILE = path.join(DATA_DIR, "history.json");
const HISTORY_FILE_RE = /^history-\d{4}-\d{2}\.jsonl$/;
const PORT_FILE = path.join(__dirname, "port.json");
const PANEL_FILE = path.join(__dirname, "panel.html");

fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------------- 凭据加解密 ---------------- */
const KEY = createHash("sha256")
  .update([
    process.env.USERNAME || process.env.USER || "user",
    process.env.COMPUTERNAME || os.hostname(),
    "codex-ssh-v2",
  ].join("|"))
  .digest();

function encrypt(text) {
  if (!text) return "";
  try {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", KEY, iv);
    const enc = Buffer.concat([c.update(text, "utf8"), c.final()]);
    return "aes:" + Buffer.concat([iv, c.getAuthTag(), enc]).toString("base64");
  } catch {
    return "b64:" + Buffer.from(text, "utf8").toString("base64");
  }
}

function decrypt(stored) {
  if (!stored) return "";
  const i = stored.indexOf(":");
  const kind = i < 0 ? "" : stored.slice(0, i);
  const val = i < 0 ? stored : stored.slice(i + 1);
  if (kind === "aes") {
    try {
      const raw = Buffer.from(val, "base64");
      const d = createDecipheriv("aes-256-gcm", KEY, raw.subarray(0, 12));
      d.setAuthTag(raw.subarray(12, 28));
      return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("utf8");
    } catch (e) {
      console.error("[codex-ssh] 解密失败:", e.message);
      return "";
    }
  }
  if (kind === "b64" || kind === "plain") return Buffer.from(val, "base64").toString("utf8");
  return stored;
}

/* ---------------- 存储 ---------------- */
function readJson(file, def) {
  if (!fs.existsSync(file)) return def;
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return def; }
}
function writeJson(file, obj) {
  const tmp = file + "." + randomUUID() + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), "utf8");
  fs.renameSync(tmp, file);
}
const loadServers = () => readJson(SERVERS_FILE, null);
const saveServers = (list) => writeJson(SERVERS_FILE, list);
const loadCreds = () => readJson(CREDS_FILE, []);
const saveCreds = (list) => writeJson(CREDS_FILE, list);

function importSSHConfig() {
  const f = path.join(os.homedir(), ".ssh", "config");
  if (!fs.existsSync(f)) return [];
  const text = fs.readFileSync(f, "utf8");
  const out = [];
  let cur = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^(\S+)\s+(.+)$/);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === "host") {
      if (cur) out.push(cur);
      cur = { name: v, hostname: v, user: "", port: 22, identityFile: "" };
    } else if (cur) {
      if (k === "hostname") cur.hostname = v;
      else if (k === "user") cur.user = v;
      else if (k === "port") cur.port = Number(v) || 22;
      else if (k === "identityfile") cur.identityFile = v.replace(/^"|"$/g, "");
    }
  }
  if (cur) out.push(cur);
  return out.filter((s) => s.name !== "*");
}
function ensureServers() {
  // 只认插件自己的服务器清单：首次运行为空，不再读取 ~/.ssh/config
  let s = loadServers();
  if (s === null) { s = []; saveServers(s); }
  return s;
}

/* ---------------- 服务器 / 凭据（对齐 agy-ssh 模型） ---------------- */
// 服务器只保存连接信息，密码统一存到 credentials.json，通过 credentialId 关联
function cleanServer(s) {
  const name = String(s.name || "").trim();
  return {
    name,
    hostname: String(s.hostname || name).trim(),
    user: String(s.user || "").trim(),
    port: Number(s.port) || 22,
    identityFile: String(s.identityFile || ""),
    group: String(s.group || "默认").trim() || "默认",
    ...(s.credentialId ? { credentialId: String(s.credentialId) } : {}),
  };
}

function credentialFor(server) {
  const creds = loadCreds();
  if (server.credentialId) {
    const linked = creds.find((c) => c.id === server.credentialId);
    if (linked) return linked;
  }
  // 兼容旧版：按 serverId 关联
  return creds.find((c) => c.serverId === server.name) || null;
}

function connectionCredential(server, body = {}) {
  const id = body.credentialId !== undefined ? body.credentialId : server.credentialId;
  if (id) {
    const credential = loadCreds().find((item) => item.id === id) ||
      loadCreds().find((item) => item.serverId === server.name);
    if (!credential) return { error: "凭据已不存在，请编辑服务器并重新选择登录方式" };
    return { credential };
  }
  if (body.username || body.password) {
    if (body.hostname !== undefined &&
        (String(body.hostname) !== String(server.hostname || server.name) ||
         Number(body.port || 22) !== Number(server.port || 22))) {
      return { error: "服务器地址已变更，请刷新后重新连接" };
    }
    return {
      credential: {
        username: String(body.username || ""),
        password: body.password ? encrypt(String(body.password)) : "",
        identityFile: String(body.identityFile || ""),
      },
    };
  }
  return { credential: credentialFor(server) };
}

/* ---------------- 安全过滤 / 审计 ---------------- */
const DENY = [
  /rm\s+-rf\s+[\/\\](\s|$)/i, /rm\s+-rf\s+\*/i, /mkfs\b/i,
  /\bdd\s+.*of=\/dev\//i, />\s*\/dev\/sd[a-z]/i, /:\(\)\{.*\};/i,
  /shutdown\b/i, /reboot\b/i, /init\s+0/i,
];
function checkCommand(cmd) {
  for (const re of DENY) if (re.test(cmd)) return re.source;
  return null;
}
function audit(entry) {
  try { fs.appendFileSync(AUDIT_LOG, JSON.stringify({ at: Date.now(), ...entry }) + "\n"); } catch {}
}
/* ---------------- 长期命令历史（按月 JSONL，永不截断） ---------------- */
function historyFileFor(at = Date.now()) {
  const d = new Date(at);
  return path.join(DATA_DIR, `history-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}.jsonl`);
}
function appendHistory(entry) {
  const at = Number(entry.at) || Date.now();
  try {
    fs.appendFileSync(historyFileFor(at), JSON.stringify({ ...entry, at }) + "\n", "utf8");
  } catch (e) {
    console.error("[codex-ssh] 写入历史失败:", e.message);
  }
}
function recordHistory(entry) {
  appendHistory(entry);
}
function migrateLegacyHistory() {
  if (!fs.existsSync(LEGACY_HISTORY_FILE)) return;
  try {
    // 已经存在新的按月文件时不再迁移，避免重复写入
    if (fs.readdirSync(DATA_DIR).some((f) => HISTORY_FILE_RE.test(f))) return;
    const arr = JSON.parse(fs.readFileSync(LEGACY_HISTORY_FILE, "utf8"));
    if (Array.isArray(arr)) for (const e of arr) appendHistory(e);
    fs.renameSync(LEGACY_HISTORY_FILE, LEGACY_HISTORY_FILE + ".migrated");
  } catch (e) {
    console.error("[codex-ssh] 迁移旧历史失败:", e.message);
  }
}
function historyFiles() {
  try {
    return fs.readdirSync(DATA_DIR).filter((f) => HISTORY_FILE_RE.test(f)).sort();
  } catch {
    return [];
  }
}
function readHistory(opts = {}) {
  const { server, search, success, source, since, limit = 500, offset = 0 } = opts;
  const q = String(search || "").toLowerCase();
  const srv = String(server || "").toLowerCase();
  const wantSuccess = success === true || success === "true" || success === "1";
  const list = [];
  for (const file of historyFiles()) {
    let text = "";
    try { text = fs.readFileSync(path.join(DATA_DIR, file), "utf8"); } catch { continue; }
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const h = JSON.parse(line);
        if (srv && !String(h.server || "").toLowerCase().includes(srv)) continue;
        if (q && !String(h.command || "").toLowerCase().includes(q)) continue;
        if (success !== undefined && success !== null && success !== "" && !!h.ok !== wantSuccess) continue;
        if (source && String(h.source || "") !== source) continue;
        if (since && Number(h.at) < Number(since)) continue;
        list.push(h);
      } catch { /* 跳过损坏行 */ }
    }
  }
  list.sort((a, b) => (a.at || 0) - (b.at || 0));
  const n = Math.max(1, Number(limit) || 500);
  const end = Math.max(0, list.length - Math.max(0, Number(offset) || 0));
  return list.slice(Math.max(0, end - n), end);
}
function countHistory() {
  let n = 0;
  for (const file of historyFiles()) {
    try { n += fs.readFileSync(path.join(DATA_DIR, file), "utf8").split("\n").filter(Boolean).length; } catch {}
  }
  return n;
}
migrateLegacyHistory();

/* ---------------- 页面回显队列（Codex 调用记录，保留最近 100 条） ---------------- */
// MCP 工具执行的命令与结果会写进这个环形队列，看板轮询后渲染成终端记录，
// 这样 GPT 在对话里跑了什么，页面上能看到同样的流水。
const CONSOLE_FEED_MAX = 100;
const CONSOLE_FEED = [];
let consoleSeq = 0;

function pushConsole(entry) {
  const item = { seq: ++consoleSeq, at: Date.now(), ...entry };
  CONSOLE_FEED.push(item);
  if (CONSOLE_FEED.length > CONSOLE_FEED_MAX) CONSOLE_FEED.splice(0, CONSOLE_FEED.length - CONSOLE_FEED_MAX);
  return item;
}

function readConsole(sinceSeq = 0, limit = CONSOLE_FEED_MAX) {
  const n = Math.min(Math.max(Number(limit) || CONSOLE_FEED_MAX, 1), CONSOLE_FEED_MAX);
  const rows = sinceSeq > 0 ? CONSOLE_FEED.filter((e) => e.seq > sinceSeq) : CONSOLE_FEED;
  return rows.slice(-n);
}

/* ---------------- 解析认证信息 ---------------- */
// 只使用插件自己保存的凭据：密码，或显式指定的私钥。
// 不读取 ~/.ssh/config，不回退到 ~/.ssh/id_* 默认密钥，也不使用 SSH_AUTH_SOCK。
function readPrivateKey(file, passphrase) {
  try {
    const p = String(file).replace(/^~[\\/]/, os.homedir() + path.sep);
    if (!fs.existsSync(p)) return null;
    const buf = fs.readFileSync(p);
    const parsed = ssh2Utils.parseKey(buf, passphrase);
    if (parsed instanceof Error) return null;
    return buf;
  } catch {
    return null;
  }
}

function resolveAuth(server, cred) {
  const passphrase = (server && server.passphrase) || (cred && cred.passphrase) || "";
  const password = cred && cred.password ? decrypt(cred.password) : "";
  const identity = String((cred && cred.identityFile) || server.identityFile || "").trim();
  let privateKey = null;
  if (identity) {
    privateKey = readPrivateKey(identity, passphrase || undefined);
    if (!privateKey) {
      throw new Error("私钥不可用：" + identity + "（文件不存在、格式不支持或需要口令）");
    }
  }
  if (!password && !privateKey) {
    throw new Error(
      "该服务器没有登录凭据。请点「🔑 登录凭据」填写密码或私钥 —— " +
      "本插件只使用自己保存的凭据，不读取本机 ~/.ssh 配置、默认密钥或 ssh-agent。"
    );
  }

  const auth = {
    host: server.hostname || server.name,
    port: Number(server.port) || 22,
    username: (cred && cred.username) || server.user || "",
    readyTimeout: 15000,
    keepaliveInterval: 15000,
    keepaliveCountMax: 3,
    tryKeyboard: true,
  };
  if (privateKey) auth.privateKey = privateKey;
  if (password) auth.password = password;
  return auth;
}

// 把 ssh2 的底层错误翻译成能直接照着做的提示
function friendlySshError(err) {
  const msg = String((err && err.message) || err || "未知错误");
  if (/All configured authentication methods failed/i.test(msg)) {
    return "认证失败：服务器不接受当前的用户名 / 密码 / 私钥";
  }
  if (/ECONNREFUSED/i.test(msg)) return "连接被拒绝（端口未开放或被防火墙拦截）";
  if (/ETIMEDOUT|Timed out|timeout/i.test(msg)) return "连接超时（网络不可达？）";
  if (/ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(msg)) return "无法解析主机名";
  if (/EHOSTUNREACH|ENETUNREACH/i.test(msg)) return "网络不可达";
  return msg;
}

/* ---------------- 持久化 SSH 会话 ---------------- */
// 结束标记：\n__CODEX_SSH_DONE_<id>_<exit>_<pwd>__END\n
const DONE_MARK = "__CODEX_SSH_DONE_";

// 终端输出的净化：去掉 ANSI 控制序列、统一换行、丢弃 NUL，
// 让看板里的文本与 Linux 里管道输出的排版一致（空白与列宽原样保留）。
function cleanTerminalText(text) {
  return String(text == null ? "" : text)
    .replace(/\x1b\][^\u0007\x1b]*(?:\u0007|\x1b\\)/g, "")   // OSC（标题、超链接等）
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")                // CSI（颜色、光标）
    .replace(/\x1b[@-_]/g, "")                                // 其它单字符 ESC 序列
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "")
    .replace(/\u0000/g, "")
    .replace(/[ \t]+$/gm, "")
    .replace(/\n{3,}/g, "\n\n");
}

// 去掉混进输出的「命令回显」和「shell 提示符」。
// 没申请 PTY 时 bash 本不回显，但登录脚本、sudo、某些发行版的 PROMPT_COMMAND
// 仍可能把提示符或命令行写进 stdout，于是这里做一次防御性剥离。
const PROMPT_LINE_RE = /^\s*[\w.\-]+@[\w.\-]+:[^\s$#]*\s*[$#]\s?/;

function stripEchoAndPrompt(text, command) {
  let lines = String(text == null ? "" : text).split("\n");
  const cmd = String(command || "").trim();

  // 开头的空行
  while (lines.length && lines[0].trim() === "") lines.shift();

  // 第一行就是命令回显（原样，或带提示符前缀）
  if (lines.length && cmd) {
    const first = lines[0];
    const bare = first.replace(PROMPT_LINE_RE, "").trim();
    if (bare === cmd || first.trim() === cmd) lines.shift();
    else if (PROMPT_LINE_RE.test(first) && bare === "") lines.shift();
  }

  // 结尾的提示符行 / 空行
  while (lines.length) {
    const last = lines[lines.length - 1];
    if (last.trim() === "" || PROMPT_LINE_RE.test(last)) lines.pop();
    else break;
  }

  return lines.join("\n");
}

class PersistentSession {
  constructor(id, server, cred, name) {
    this.id = id;
    this.serverName = server.name;
    this.serverConfig = server;
    this.cred = cred;
    this.name = name || server.name;
    this.cwd = "~";
    this.createdAt = Date.now();
    this.lastActiveAt = Date.now();
    this.commandCount = 0;
    this.state = "connecting";
    this.queue = [];
    this.busy = false;
    this.client = null;
    this.stream = null;
    this.buffer = "";
    this.current = null;
    this.keepalive = null;
    this.reconnectTimer = null;
    this.closed = false;
  }

  async connect() {
    this.state = "connecting";
    const auth = resolveAuth(this.serverConfig, this.cred);
    return new Promise((resolve, reject) => {
      const client = new Client();
      this.client = client;
      let settled = false;

      // 服务器只开 keyboard-interactive 时也能用密码登录
      if (auth.password) {
        client.on("keyboard-interactive", (name, instructions, lang, prompts, finish) => {
          finish((prompts || []).map(() => auth.password));
        });
      }

      client.on("ready", () => {
        // 明确不申请 PTY：没有回显、没有提示符，读到的就是命令本身的输出，跟管道里的 Linux 输出一致
        client.shell(false, (err, stream) => {
          if (err) {
            settled = true;
            this.state = "error";
            return reject(new Error(friendlySshError(err)));
          }
          this.stream = stream;
          stream.on("data", (d) => this._onData(d));
          stream.stderr.on("data", (d) => this._onData(d));
          stream.on("close", () => this._onStreamClose());
          client.on("close", () => this._onStreamClose());

          this.keepalive = setInterval(() => {
            try { client.sendKeepalive(); } catch {}
          }, 15000);

          settled = true;
          this.state = "connected";
          // 等待 shell 提示符稳定后 probe 初始 cwd
          this._probeCwd().then(resolve).catch(resolve);
        });
      });

      client.on("error", (err) => {
        if (!settled) { settled = true; reject(new Error(friendlySshError(err))); }
        else console.error("[codex-ssh] SSH 错误:", err.message);
      });
      client.on("close", () => {
        if (!settled) { settled = true; reject(new Error("SSH 连接在就绪前关闭")); }
      });

      try { client.connect(auth); } catch (e) {
        settled = true;
        reject(new Error(friendlySshError(e)));
      }
    });
  }

  _onData(data) {
    const text = data.toString("utf8");
    this.buffer += text;
    this.lastActiveAt = Date.now();
    this._processBuffer();
  }

  _processBuffer() {
    const cur = this.current;
    if (!cur) return;
    const re = new RegExp("\\n?" + DONE_MARK + cur.id + "_(\\d+)_([\\s\\S]*?)__END\\r?\\n?");
    const m = re.exec(this.buffer);
    if (!m) return;

    const stdout = stripEchoAndPrompt(cleanTerminalText(this.buffer.slice(0, m.index)), cur.cmd);
    const code = Number(m[1]);
    const cwd = String(m[2] || "").replace(/[\r\n]/g, "").trim();
    if (cwd) this.cwd = cwd;
    this.buffer = this.buffer.slice(m.index + m[0].length);
    this._finishCurrent({ ok: code === 0, code, stdout, cwd: this.cwd });
  }

  _finishCurrent(result) {
    const cur = this.current;
    if (!cur) return;
    if (cur.timer) clearTimeout(cur.timer);
    this.current = null;
    this.busy = false;
    const ms = Date.now() - cur.startAt;
    cur.resolve({ ...result, ms, command: cur.cmd, session: this.id });
    setImmediate(() => this._drain());
  }

  _onStreamClose() {
    // stream 与 client 的 close 都会触发，这里只处理一次，避免重复排队重连
    if (this.closed || this.state === "disconnected") return;
    clearInterval(this.keepalive);
    this.state = "disconnected";
    this.client = null;
    this.stream = null;
    if (this.current) {
      const cur = this.current;
      if (cur.timer) clearTimeout(cur.timer);
      this.current = null;
      this.busy = false;
      cur.resolve({
        ok: false, code: -1, stdout: stripEchoAndPrompt(cleanTerminalText(this.buffer), cur.cmd), stderr: "SSH 连接已断开",
        cwd: this.cwd, ms: Date.now() - cur.startAt, command: cur.cmd, session: this.id,
      });
    }
    // 自动重连
    if (!this.closed) {
      this.reconnectTimer = setTimeout(async () => {
        try { await this.connect(); } catch (e) { console.error("[codex-ssh] 重连失败:", e.message); }
      }, 2000);
    }
  }

  async _probeCwd() {
    return this.run("pwd", 5000);
  }

  async ensureReady() {
    if (this.state === "connected" && this.stream) return;
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.client) { try { this.client.end(); } catch {} this.client = null; }
    await this.connect();
  }

  run(cmd, timeout = 30000) {
    return new Promise((resolve) => {
      this.queue.push({ id: randomUUID().slice(0, 8), cmd, timeout, resolve, startAt: Date.now() });
      this._drain();
    });
  }

  _drain() {
    if (this.busy || this.queue.length === 0 || this.state !== "connected" || !this.stream) return;
    this.busy = true;
    const task = this.queue.shift();
    this.current = task;
    this.commandCount++;
    // 丢掉上一条（可能是超时命令）遗留的碎片，避免串到这次输出里
    this.buffer = "";

    // 结束标记协议：命令输出之后打印一行带退出码和 cwd 的标记，用唯一 id 隔离。
    // 因为没有 PTY，这行 printf 不会被回显，输出里只会出现真正的结果。
    const wrapped =
      `${task.cmd}\n` +
      `__cy_rc=$?\n` +
      `printf '\\n${DONE_MARK}${task.id}_%d_%s__END\\n' "$__cy_rc" "$PWD"\n`;

    try {
      this.stream.write(wrapped);
    } catch (e) {
      this._finishCurrent({ ok: false, code: -1, stdout: "", stderr: friendlySshError(e), cwd: this.cwd });
      return;
    }

    task.timer = setTimeout(() => {
      if (this.current === task) {
        const ms = Date.now() - task.startAt;
        this.current = null;
        this.busy = false;
        task.resolve({
          ok: false, code: -1, stdout: stripEchoAndPrompt(cleanTerminalText(this.buffer), task.cmd),
          stderr: `命令超时（${Math.round((task.timeout || 30000) / 1000)}s）`, cwd: this.cwd, ms,
          command: task.cmd, session: this.id,
        });
        this.buffer = "";
        setImmediate(() => this._drain());
      }
    }, Math.max(task.timeout || 30000, 1000));
  }

  close() {
    this.closed = true;
    clearInterval(this.keepalive);
    clearTimeout(this.reconnectTimer);
    if (this.client) { try { this.client.end(); } catch {} }
    this.state = "closed";
  }
}

/* ---------------- 会话池 ---------------- */
const SESSION_POOL = new Map();
const SESSION_ALIAS = new Map();   // 短别名（s1、s2…）-> 完整 session id

// 给新会话分配一个稳定短别名，方便 MCP 侧少传长 id
function nextAlias() {
  let n = 1;
  while (SESSION_ALIAS.has("s" + n)) n++;
  return "s" + n;
}
function bindAlias(alias, id) {
  if (alias) SESSION_ALIAS.set(String(alias), id);
}
function unbindAlias(id) {
  for (const [alias, target] of SESSION_ALIAS) if (target === id) SESSION_ALIAS.delete(alias);
}
// 接受完整 id、短别名，或 id 前缀；返回 session 对象
function findSession(ref) {
  const key = String(ref || "").trim();
  if (!key) return null;
  if (SESSION_POOL.has(key)) return SESSION_POOL.get(key);
  const byAlias = SESSION_ALIAS.get(key);
  if (byAlias && SESSION_POOL.has(byAlias)) return SESSION_POOL.get(byAlias);
  // 前缀匹配（唯一时生效）
  const prefix = [...SESSION_POOL.keys()].filter((id) => id.includes(key));
  return prefix.length === 1 ? SESSION_POOL.get(prefix[0]) : null;
}

/* ---------------- 一次性 SSH 执行 ---------------- */
async function execOnce(serverObj, command, timeout = 30000, body = {}, credOverride) {
  const servers = ensureServers();
  const srv = typeof serverObj === "string"
    ? servers.find((s) => s.name === serverObj)
    : servers.find((s) => s.name === (serverObj.name || serverObj));
  if (!srv) throw new Error("服务器未配置: " + (serverObj.name || serverObj));
  const { credential: resolved, error } = credOverride !== undefined
    ? { credential: credOverride }
    : connectionCredential(srv, body);
  if (error) throw new Error(error);
  const auth = resolveAuth(srv, resolved);

  return new Promise((resolve) => {
    const client = new Client();
    let done = false;
    let timer = null;
    const startedAt = Date.now();
    const finish = (r) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      try { client.end(); } catch {}
      resolve({ ...r, ms: r.ms || Date.now() - startedAt });
    };

    if (auth.password) {
      client.on("keyboard-interactive", (name, instructions, lang, prompts, finishKb) => {
        finishKb((prompts || []).map(() => auth.password));
      });
    }

    client.on("ready", () => {
      client.exec(command, (err, stream) => {
        if (err) return finish({ ok: false, code: -1, stdout: "", stderr: friendlySshError(err) });
        let out = "", errBuf = "";
        stream.on("data", (d) => { out += d.toString("utf8"); });
        stream.stderr.on("data", (d) => { errBuf += d.toString("utf8"); });
        stream.on("close", (code) => finish({
          ok: code === 0, code,
          stdout: cleanTerminalText(out), stderr: cleanTerminalText(errBuf),
        }));
      });
    });
    client.on("error", (e) => finish({ ok: false, code: -1, stdout: "", stderr: friendlySshError(e) }));
    client.on("close", () => finish({ ok: false, code: -1, stdout: "", stderr: "连接关闭" }));
    timer = setTimeout(() => finish({ ok: false, code: -1, stdout: "", stderr: `连接超时 ${Math.round(timeout / 1000)}s` }), timeout);
    try { client.connect(auth); } catch (e) { finish({ ok: false, code: -1, stdout: "", stderr: friendlySshError(e) }); }
  });
}

/* ---------------- HTTP API ---------------- */
const START_AT = Date.now();

function json(res, obj) {
  res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const method = req.method.toLowerCase();
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Allow-Private-Network", "true");
  res.setHeader("Access-Control-Max-Age", "86400");
  if (method === "options") { res.writeHead(204); res.end(); return; }

  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", async () => {
    let b = {};
    try { b = body ? JSON.parse(body) : {}; } catch { return json(res, { ok: false, error: "JSON 解析失败" }); }
    try {
      const p = url.pathname;
      let r;

      // 网页看板（Codex 没有侧边栏注入机制，直接用浏览器打开 http://127.0.0.1:18762/）
      if (method === "get" && (p === "/" || p === "/panel.html")) {
        try {
          const html = fs.readFileSync(PANEL_FILE);
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
          res.end(html);
        } catch (e) {
          res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("panel.html 未找到: " + e.message);
        }
        return;
      }
      if (method === "get" && p === "/favicon.ico") { res.writeHead(204); res.end(); return; }

      if (p === "/api/status") {
        r = {
          ok: true, message: "API 正常", uptime: Date.now() - START_AT,
          servers: ensureServers().length, credentials: loadCreds().length,
          sessions: SESSION_POOL.size, history: countHistory(),
        };
      } else if (p === "/api/servers") {
        if (method === "get") r = { ok: true, servers: ensureServers() };
        else if (method === "post") {
          const list = ensureServers();
          const s = cleanServer(b);
          if (!s.name) r = { ok: false, error: "请填写服务器名称" };
          else if (s.port < 1 || s.port > 65535) r = { ok: false, error: "端口需在 1-65535 之间" };
          else if (list.some((x) => x.name === s.name)) r = { ok: false, error: "服务器名称已存在" };
          else {
            list.push(s);
            saveServers(list);
            audit({ action: "server-add", name: s.name, group: s.group });
            r = { ok: true, server: s, servers: list };
          }
        } else if (method === "put") {
          const list = ensureServers();
          const oldName = String(b.oldName || b.name || "").trim();
          const s = cleanServer(b);
          const i = list.findIndex((x) => x.name === oldName);
          if (!oldName || !s.name) r = { ok: false, error: "请填写服务器名称" };
          else if (s.port < 1 || s.port > 65535) r = { ok: false, error: "端口需在 1-65535 之间" };
          else if (i < 0) r = { ok: false, error: "未找到服务器: " + oldName };
          else if (s.name !== oldName && list.some((x) => x.name === s.name)) r = { ok: false, error: "服务器名称已存在" };
          else {
            const next = { ...list[i], ...s };
            // 添加/编辑表单不再暴露私钥路径，未提交时保留原值
            if (!Object.prototype.hasOwnProperty.call(b, "identityFile")) {
              next.identityFile = list[i].identityFile || "";
            }
            // 允许显式清除 credentialId（选择“不使用已保存凭据”）
            if (Object.prototype.hasOwnProperty.call(b, "credentialId")) {
              if (b.credentialId) next.credentialId = String(b.credentialId);
              else delete next.credentialId;
            }
            list[i] = next;
            saveServers(list);
            audit({ action: "server-edit", from: oldName, to: s.name, group: s.group });
            r = { ok: true, server: next, servers: list };
          }
        } else if (method === "delete") {
          const name = String(b.name || "").trim();
          const list = ensureServers().filter((s) => s.name !== name);
          saveServers(list);
          audit({ action: "server-delete", name });
          r = { ok: true, servers: list };
        } else r = { ok: false, error: "方法不支持" };
      } else if (p === "/api/servers/import-ssh") {
        // 显式导入：默认绝不读取 ~/.ssh/config，只有用户点了「从 SSH 配置导入」才执行
        if (method !== "post") r = { ok: false, error: "方法不支持" };
        else {
          const list = ensureServers();
          let found = [];
          try { found = importSSHConfig(); } catch (e) { r = { ok: false, error: "读取 ~/.ssh/config 失败：" + e.message }; }
          if (!r) {
            const added = [];
            const skipped = [];
            for (const s of found) {
              if (!s.name || list.some((x) => x.name === s.name)) { skipped.push(s.name); continue; }
              list.push(cleanServer({ ...s, group: s.group || "导入" }));
              added.push(s.name);
            }
            if (added.length) { saveServers(list); audit({ action: "server-import", added }); }
            r = { ok: true, added, skipped, servers: list };
          }
        }
      } else if (p === "/api/servers/credential") {
        // 连接成功后原子保存登录凭据并关联到服务器（与 agy-ssh 一致）
        if (method !== "post") r = { ok: false, error: "方法不支持" };
        else {
          const name = String(b.server || b.name || "").trim();
          const hostname = String(b.hostname || name);
          const port = Number(b.port) || 22;
          const username = String(b.username || "").trim();
          const password = String(b.password || "");
          const id = String(b.id || ("ssh-" + randomBytes(16).toString("hex")));
          if (!username || !password || !/^ssh-[0-9a-f]{32}$/.test(id)) {
            r = { ok: false, error: "缺少有效的登录凭据" };
          } else {
            const servers = ensureServers();
            const index = servers.findIndex((s) => s.name === name);
            const current = servers[index];
            if (!current || (current.hostname || current.name) !== hostname || (Number(current.port) || 22) !== port) {
              r = { ok: false, error: "服务器配置已变更，请刷新后重新连接" };
            } else {
              const credentials = loadCreds();
              const account = username;
              const saved = credentials.find((item) =>
                item.username === account && item.password && decrypt(item.password) === password);
              if (current.credentialId && (current.credentialId === id || current.credentialId === saved?.id)) {
                r = { ok: true, server: current };
              } else if (current.credentialId || credentials.some((item) => item.id === id)) {
                r = { ok: false, error: "凭据配置已变更，请刷新后重新连接" };
              } else {
                const credential = saved || {
                  id, name: account, username: account, password: encrypt(password), identityFile: "",
                };
                const updated = { ...current, credentialId: credential.id };
                if (!saved) saveCreds([...credentials, credential]);
                try {
                  servers[index] = updated;
                  saveServers(servers);
                } catch (e) {
                  if (!saved) saveCreds(credentials);
                  throw e;
                }
                audit({ action: "credential-save", name: credential.name, server: current.name });
                r = { ok: true, server: updated };
              }
            }
          }
        }
      } else if (p === "/api/credentials") {
        if (method === "get") {
          const list = loadCreds().map((c) => ({
            id: c.id, name: c.name, username: c.username,
            hasPassword: !!c.password, identityFile: c.identityFile || "",
            serverId: c.serverId || "",
          }));
          r = { ok: true, credentials: list, creds: list };
        } else if (method === "post") {
          const list = loadCreds();
          const id = String(b.id || ("ssh-" + randomBytes(16).toString("hex")));
          const i = list.findIndex((c) => c.id === id);
          const username = String(b.username !== undefined ? b.username : (list[i]?.username || "")).trim();
          const name = String(b.name || username || list[i]?.name || "").trim();
          if (!name) r = { ok: false, error: "缺少角色名称" };
          else {
            const password = b.password === undefined
              ? (list[i]?.password || "")
              : (b.password ? encrypt(String(b.password)) : "");
            const c = {
              id, name, username, password,
              identityFile: String(b.identityFile !== undefined ? b.identityFile : (list[i]?.identityFile || "")),
            };
            if (i >= 0) list[i] = c; else list.push(c);
            saveCreds(list);
            audit({ action: "credential-save", name: c.name });
            const masked = list.map((x) => ({
              id: x.id, name: x.name, username: x.username,
              hasPassword: !!x.password, identityFile: x.identityFile || "",
              serverId: x.serverId || "",
            }));
            r = { ok: true, credential: masked.find((x) => x.id === id), credentials: masked, creds: masked };
          }
        } else if (method === "delete") {
          const id = String(b.id || "");
          const list = loadCreds().filter((c) => c.id !== id);
          saveCreds(list);
          audit({ action: "credential-delete", id });
          r = { ok: true, credentials: list.map((x) => ({ id: x.id, name: x.name, username: x.username, hasPassword: !!x.password })) };
        } else r = { ok: false, error: "方法不支持" };
      } else if (p === "/api/exec") {
        const { server: name, command, cwd, timeout } = b;
        const source = String(b.source || "panel");
        const tool = String(b.tool || "");
        if (!name || !command) r = { ok: false, error: "缺少 server 或 command" };
        else {
          const denied = checkCommand(command);
          if (denied) {
            recordHistory({ server: name, command, cwd: cwd || "", ok: false, code: "denied", duration: 0, source, tool, error: "命令被安全策略拦截: " + denied });
            audit({ type: "exec", server: name, command, ok: false, code: "denied", source, tool });
            r = { ok: false, error: "命令被安全策略拦截: " + denied };
          } else {
            const full = cwd ? `cd ${cwd} && ${command}` : command;
            let result;
            try {
              result = await execOnce(name, full, timeout || 30000, b);
            } catch (e) {
              recordHistory({ server: name, command, cwd: cwd || "", ok: false, code: -1, duration: 0, source, tool, error: e.message });
              audit({ type: "exec", server: name, command, ok: false, code: -1, source, tool, error: e.message });
              return json(res, { ok: false, error: e.message });
            }
            recordHistory({
              server: name, command, cwd: cwd || "", ok: result.ok, code: result.code,
              duration: result.ms || 0, source, tool,
              ...(result.ok ? {} : { error: String(result.stderr || "").slice(0, 1000) }),
            });
            audit({ type: "exec", server: name, command, ok: result.ok, code: result.code, ms: result.ms || 0, source, tool });
            // Codex / MCP 触发的命令回显到看板
            if (source !== "panel") {
              pushConsole({
                source, tool, kind: "exec", server: name,
                command, cwd: result.cwd || cwd || "",
                stdout: result.stdout || "", stderr: result.stderr || "",
                ok: result.ok, code: result.code, ms: result.ms || 0,
              });
            }
            r = { ok: true, session: "one-shot-" + Date.now(), ...result, oneShot: true };
          }
        }
      } else if (p === "/api/batch") {
        // 批量「只读」命令：一个连接跑完多条，各自返回退出码，便于定位哪条失败。
        // 只读判定：默认拒绝含写操作特征（重定向到文件、rm/mv/cp、git commit、sudo 等）的命令。
        const name = b.server;
        const commands = Array.isArray(b.commands) ? b.commands : [];
        const source = String(b.source || "panel");
        const tool = String(b.tool || "");
        const READONLY_WRITE_RE = /(?:^|[^\\])(>>?|\|\s*tee\b)|\b(rm|mv|cp|dd|mkdir|rmdir|touch|chmod|chown|ln|truncate|sed\s+-i|git\s+(commit|push|reset|checkout|merge|rebase|clean|stash\s+drop)|sudo|apt|apt-get|yum|dnf|pip\s+install|npm\s+i(nstall)?|kill|pkill|systemctl|service)\b/i;

        if (!name) r = { ok: false, error: "缺少 server 参数" };
        else if (!commands.length) r = { ok: false, error: "缺少 commands 参数（数组）" };
        else if (commands.length > 50) r = { ok: false, error: "一次最多 50 条命令" };
        else {
          const blocked = commands
            .map((c, i) => ({ i, c: String(c) }))
            .filter(({ c }) => READONLY_WRITE_RE.test(c) || checkCommand(c));
          if (blocked.length) {
            r = {
              ok: false,
              error: "批量模式只允许只读命令，以下命令被拦截：" + blocked.map((x) => `#${x.i + 1} ${x.c}`).join("; "),
              blocked: blocked.map((x) => ({ index: x.i, command: x.c })),
            };
          } else {
            const results = [];
            let failed = 0;
            try {
              for (let i = 0; i < commands.length; i++) {
                const cmd = String(commands[i]);
                const one = await execOnce(name, cmd, b.timeout || 30000, b);
                const at = Date.now();
                if (!one.ok) failed++;
                results.push({
                  index: i,
                  command: cmd,
                  ok: one.ok,
                  code: one.code,
                  stdout: one.stdout || "",
                  stderr: one.stderr || "",
                  ms: one.ms || 0,
                });
                recordHistory({
                  server: name, command: cmd, cwd: b.cwd || "", ok: one.ok, code: one.code,
                  duration: one.ms || 0, source, tool, batch: true,
                  ...(one.ok ? {} : { error: String(one.stderr || "").slice(0, 1000) }),
                });
                audit({ type: "batch", server: name, command: cmd, ok: one.ok, code: one.code, ms: one.ms || 0, source, tool });
                if (source !== "panel") {
                  pushConsole({
                    source, tool, kind: "batch", server: name,
                    command: cmd, cwd: b.cwd || "",
                    stdout: one.stdout || "", stderr: one.stderr || "",
                    ok: one.ok, code: one.code, ms: one.ms || 0,
                    batchIndex: i + 1, batchSize: commands.length,
                  });
                }
              }
              r = { ok: true, total: results.length, failed, results };
            } catch (e) {
              r = { ok: false, error: e.message, results };
            }
          }
        }
      } else if (p === "/api/console") {
        // 看板轮询这个接口拿 Codex 调用记录；?since=<seq> 只取增量
        const q = url.searchParams;
        const since = Number(q.get("since") || b.since || 0) || 0;
        r = {
          ok: true,
          max: CONSOLE_FEED_MAX,
          last: consoleSeq,
          entries: readConsole(since, Number(q.get("limit") || b.limit || CONSOLE_FEED_MAX)),
        };
      } else if (p === "/api/sessions/start") {
        const name = b.server;
        if (!name) r = { ok: false, error: "缺少 server 参数" };
        else {
          const srv = ensureServers().find((s) => s.name === name);
          if (!srv) r = { ok: false, error: "服务器未配置: " + name };
          else {
            const { credential: cred, error: credErr } = connectionCredential(srv, b);
            if (credErr) r = { ok: false, error: credErr };
            else {
              const id = "session-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
              const sess = new PersistentSession(id, srv, cred, b.name);
              try {
                await sess.connect();
                SESSION_POOL.set(id, sess);
                const alias = String(b.alias || "").trim() || nextAlias();
                if (!SESSION_ALIAS.has(alias) || SESSION_ALIAS.get(alias) === id) bindAlias(alias, id);
                r = { ok: true, session: id, alias, cwd: sess.cwd };
                if (String(b.source || "") !== "panel") {
                  pushConsole({
                    source: String(b.source || "codex"), tool: String(b.tool || "ssh_session_start"),
                    kind: "connect", server: srv.name, alias, cwd: sess.cwd,
                    command: "", stdout: "", stderr: "", ok: true, code: 0, ms: 0,
                  });
                }
              } catch (e) { r = { ok: false, error: "会话创建失败: " + e.message }; }
            }
          }
        }
      } else if (p === "/api/sessions/send") {
        const sess = findSession(b.session);
        const source = String(b.source || "panel");
        const tool = String(b.tool || "");
        if (!sess) r = { ok: false, error: "会话不存在: " + b.session };
        else if (!b.command) r = { ok: false, error: "缺少 command" };
        else {
          const denied = checkCommand(b.command);
          if (denied) {
            recordHistory({ server: sess.serverName, command: b.command, cwd: sess.cwd, ok: false, code: "denied", duration: 0, session: b.session, source, tool, error: "命令被安全策略拦截: " + denied });
            audit({ type: "session", server: sess.serverName, command: b.command, session: b.session, ok: false, code: "denied", source, tool });
            r = { ok: false, error: "命令被安全策略拦截: " + denied };
          } else {
            try { await sess.ensureReady(); } catch (e) { return json(res, { ok: false, error: "会话就绪失败: " + e.message }); }
            const result = await sess.run(b.command, b.timeout || 30000);
            recordHistory({
              server: sess.serverName, command: b.command, cwd: result.cwd || sess.cwd,
              ok: result.ok, code: result.code, duration: result.ms || 0,
              session: b.session, source, tool,
              ...(result.ok ? {} : { error: String(result.stderr || "").slice(0, 1000) }),
            });
            audit({ type: "session", server: sess.serverName, command: b.command, session: b.session, ok: result.ok, code: result.code, ms: result.ms || 0, source, tool });
            r = { ok: true, ...result };
            r.alias = [...SESSION_ALIAS].find(([, target]) => target === sess.id)?.[0] || "";
            if (source !== "panel") {
              pushConsole({
                source, tool, kind: "session", server: sess.serverName,
                alias: r.alias, session: sess.id,
                command: b.command, cwd: result.cwd || sess.cwd,
                stdout: result.stdout || "", stderr: result.stderr || "",
                ok: result.ok, code: result.code, ms: result.ms || 0,
              });
            }
          }
        }
      } else if (p === "/api/sessions/list") {
        const list = [];
        for (const [id, s] of SESSION_POOL) {
          if (b.server && s.serverName !== b.server) continue;
          const alias = [...SESSION_ALIAS].find(([, target]) => target === id)?.[0] || "";
          list.push({
            id, alias, server: s.serverName, name: s.name, state: s.state, cwd: s.cwd,
            commandCount: s.commandCount, age: Date.now() - s.createdAt,
            idle: Date.now() - s.lastActiveAt,
          });
        }
        r = { ok: true, sessions: list };
      } else if (p === "/api/sessions/close") {
        if (b.session === "all") {
          for (const s of SESSION_POOL.values()) s.close();
          const n = SESSION_POOL.size;
          SESSION_POOL.clear();
          SESSION_ALIAS.clear();
          r = { ok: true, closedCount: n };
        } else {
          const s = findSession(b.session);
          if (!s) r = { ok: false, error: "会话不存在" };
          else { s.close(); SESSION_POOL.delete(s.id); unbindAlias(s.id); r = { ok: true, closedCount: 1 }; }
        }
      } else if (p === "/api/connection/status") {
        switch (b.action) {
          case "status":
            r = { ok: true, activeSessions: SESSION_POOL.size, sessionIds: [...SESSION_POOL.keys()], aliases: Object.fromEntries(SESSION_ALIAS) }; break;
          case "reconnect":
            for (const s of SESSION_POOL.values()) { try { await s.ensureReady(); } catch {} }
            r = { ok: true, reconnected: SESSION_POOL.size }; break;
          case "disconnect":
            {
              const n = SESSION_POOL.size;
              for (const s of SESSION_POOL.values()) s.close();
              SESSION_POOL.clear();
              SESSION_ALIAS.clear();
              r = { ok: true, disconnected: n };
            }
            break;
          case "cleanup":
            for (const s of SESSION_POOL.values()) s.close();
            SESSION_POOL.clear();
            SESSION_ALIAS.clear();
            r = { ok: true, cleaned: true }; break;
          default: r = { ok: false, error: "未知 action: " + b.action };
        }
      } else if (p === "/api/test") {
        const srv = ensureServers().find((s) => s.name === String(b.server || ""));
        if (!srv) r = { ok: false, error: "服务器未找到" };
        else {
          const { credential: cred, error } = connectionCredential(srv, b);
          if (error) r = { ok: false, error };
          else {
            const result = await execOnce(srv, "echo __CODEX_SSH_OK__", 10000, {}, cred);
            r = {
              ok: !!(result.ok && String(result.stdout || "").includes("__CODEX_SSH_OK__")),
              out: result.stdout || "", err: result.stderr || "",
              ...(result.ok ? {} : { error: result.stderr || "连接失败" }),
            };
          }
        }
      } else if (p === "/api/health-check") {
        const srv = ensureServers().find((s) => s.name === b.server);
        if (!srv) r = { ok: false, error: "服务器未配置: " + b.server };
        else {
          const result = await execOnce(srv, "echo __CODEX_HEALTHY__", 5000, b);
          const ok = result.ok && result.stdout.includes("__CODEX_HEALTHY__");
          r = { ok: true, server: b.server, status: ok ? "online" : "warning", ...(b.detailed ? { stdout: result.stdout, stderr: result.stderr } : {}) };
        }
      } else if (p === "/api/history") {
        const q = url.searchParams;
        const limit = Number(q.get("limit") || b.limit || 500);
        r = {
          ok: true,
          total: countHistory(),
          history: readHistory({
            server: q.get("server") || b.server || "",
            search: q.get("search") || b.search || "",
            success: q.has("success") ? q.get("success") : b.success,
            source: q.get("source") || b.source || "",
            since: q.get("since") || b.since || 0,
            offset: Number(q.get("offset") || b.offset || 0),
            limit: Number.isFinite(limit) && limit > 0 ? limit : 500,
          }),
        };
      } else if (p === "/api/sftp/upload" || p === "/api/sftp/download") {
        r = { ok: false, error: "SFTP 在此精简版中不可用，请使用 scp 或 SSH 密钥认证" };
      } else {
        r = { ok: false, error: "未知路径: " + p };
      }
      json(res, r);
    } catch (e) {
      console.error("[codex-ssh] API error:", e);
      json(res, { ok: false, error: e.message });
    }
  });
});

/* ---------------- 启动 ---------------- */
let port = Number(process.env.CODEX_SSH_PORT);
if (!port) { try { port = JSON.parse(fs.readFileSync(PORT_FILE, "utf8")).port; } catch {} }
if (!port) port = 18762;
fs.writeFileSync(PORT_FILE, JSON.stringify({ port }), "utf8");

server.listen(port, "127.0.0.1", () => {
  console.log(`[codex-ssh] 本地 HTTP API 运行在 http://127.0.0.1:${port}`);
});

process.on("SIGTERM", () => {
  for (const s of SESSION_POOL.values()) s.close();
  server.close(() => process.exit(0));
});
