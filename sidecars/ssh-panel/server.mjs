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
  createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID,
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
// 审计日志限容：仅保留最近的 MAX_AUDIT_BYTES，避免长期运行下无界增长（本地工具，上限宽松）
const MAX_AUDIT_BYTES = 5 * 1024 * 1024;
// 历史按自然月追加写入，按 MAX_HISTORY_* 限容保留；旧的 history.json 会在启动时自动迁移一次。
const LEGACY_HISTORY_FILE = path.join(DATA_DIR, "history.json");
const KNOWN_HOSTS_FILE = path.join(DATA_DIR, "known_hosts.json");
const HISTORY_FILE_RE = /^history-\d{4}-\d{2}\.jsonl$/;
// 历史治理：每个自然月最多保留 MAX_HISTORY_PER_FILE 条，且最多保留 MAX_HISTORY_MONTHS 个月，
// 防止长期运行下历史文件无界增长。上限较宽松，避免误删近期记录。
const MAX_HISTORY_PER_FILE = 5000;
const MAX_HISTORY_MONTHS = 12;
const PORT_FILE = path.join(__dirname, "port.json");
const PANEL_FILE = path.join(__dirname, "panel.html");

fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------------- 凭据加解密 ---------------- */
// 使用不依赖环境变量的 os.userInfo().username 与小写 os.hostname()，
// 避免 Codex 沙箱（剥离 COMPUTERNAME）与 Windows 计划任务/终端之间密钥不一致。
function deriveKey(user, host) {
  return createHash("sha256").update([user, host, "codex-ssh-v2"].join("|")).digest();
}
const CANON_USER = (() => {
  try { return os.userInfo().username || "user"; } catch { return process.env.USERNAME || process.env.USER || "user"; }
})();
const CANON_HOST = (os.hostname() || "localhost").toLowerCase();
const KEY = deriveKey(CANON_USER, CANON_HOST);
const FALLBACK_KEYS = (() => {
  const seen = new Set([KEY.toString("hex")]);
  const out = [];
  const pairs = [
    [process.env.USERNAME || process.env.USER || "user", process.env.COMPUTERNAME || os.hostname()],
    [CANON_USER, CANON_HOST.toUpperCase()],
    ["user", CANON_HOST],
    ["user", CANON_HOST.toUpperCase()],
  ];
  for (const [u, h] of pairs) {
    const k = deriveKey(u, h);
    const hex = k.toString("hex");
    if (!seen.has(hex)) { seen.add(hex); out.push(k); }
  }
  return out;
})();

function encrypt(text) {
  if (!text) return "";
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", KEY, iv);
  const enc = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return "aes:" + Buffer.concat([iv, c.getAuthTag(), enc]).toString("base64");
}

function decryptWithKey(raw, key) {
  const d = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("utf8");
}

function decrypt(stored) {
  if (!stored) return "";
  const i = stored.indexOf(":");
  const kind = i < 0 ? "" : stored.slice(0, i);
  const val = i < 0 ? stored : stored.slice(i + 1);
  if (kind === "aes") {
    const raw = Buffer.from(val, "base64");
    for (const k of [KEY, ...FALLBACK_KEYS]) {
      try { return decryptWithKey(raw, k); } catch {}
    }
    console.error("[codex-ssh] 解密失败: 无法使用当前主机密钥解密");
    return "";
  }
  // 兼容旧数据：b64 为历史回退的 base64；plain 为明文（原样返回，不做 base64 解码）
  if (kind === "b64") return Buffer.from(val, "base64").toString("utf8");
  if (kind === "plain") return val;
  return stored;
}

/* ---------------- 存储 ---------------- */
function readJson(file, def) {
  if (!fs.existsSync(file)) return def;
  try { return JSON.parse(fs.readFileSync(file, "utf8")); }
  catch {
    // 文件存在但损坏：备份为 .corrupt 再返回默认值，避免后续 saveJson 直接覆盖导致数据丢失
    try { fs.renameSync(file, file + ".corrupt"); } catch {}
    return def;
  }
}
function writeJson(file, obj) {
  const tmp = file + "." + randomUUID() + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), "utf8");
  fs.renameSync(tmp, file);
}
let serversCache = undefined;
let credsCache = undefined;
function loadServers() {
  if (serversCache === undefined) serversCache = readJson(SERVERS_FILE, null);
  return serversCache;
}
function saveServers(list) {
  serversCache = list;
  writeJson(SERVERS_FILE, list);
}
function loadCreds() {
  if (credsCache === undefined) credsCache = readJson(CREDS_FILE, []);
  return credsCache;
}
function saveCreds(list) {
  credsCache = list;
  writeJson(CREDS_FILE, list);
}

function parseSSHConfigFile(filePath, out, visited, depth = 0) {
  if (depth > 3 || visited.has(filePath) || !fs.existsSync(filePath)) return;
  visited.add(filePath);
  const text = fs.readFileSync(filePath, "utf8");
  let cur = null;
  const sshDir = path.join(os.homedir(), ".ssh");
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^(\S+)\s+(.+)$/);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === "include") {
      if (cur) { out.push(cur); cur = null; }
      for (const pat of v.split(/\s+/)) {
        const cleanPat = pat.replace(/^"|"$/g, "").replace(/^~(?=[\\/]|$)/, os.homedir());
        const absPat = path.isAbsolute(cleanPat) ? cleanPat : path.join(sshDir, cleanPat);
        if (absPat.includes("*")) {
          const dir = path.dirname(absPat);
          const baseRe = new RegExp("^" + path.basename(absPat).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
          if (fs.existsSync(dir)) {
            try {
              for (const entry of fs.readdirSync(dir)) {
                if (baseRe.test(entry)) parseSSHConfigFile(path.join(dir, entry), out, visited, depth + 1);
              }
            } catch {}
          }
        } else {
          parseSSHConfigFile(absPat, out, visited, depth + 1);
        }
      }
    } else if (k === "host") {
      if (cur) out.push(cur);
      cur = { name: v, hostname: v, user: "", port: 22, identityFile: "" };
    } else if (cur) {
      if (k === "hostname") cur.hostname = v;
      else if (k === "user") cur.user = v;
      else if (k === "port") cur.port = Number(v) || 22;
      else if (k === "identityfile") cur.identityFile = v.replace(/^"|"$/g, "");
      else if (k === "proxyjump") cur.proxyJump = v;
    }
  }
  if (cur) out.push(cur);
}

function importSSHConfig() {
  const f = path.join(os.homedir(), ".ssh", "config");
  const out = [];
  parseSSHConfigFile(f, out, new Set(), 0);
  return out.filter((s) => s.name && !s.name.includes("*"));
}
function ensureServers() {
  // 只认插件自己的服务器清单：首次运行为空，不再读取 ~/.ssh/config
  let s = loadServers();
  if (s === null) { s = []; saveServers(s); }
  return s;
}

/* ---------------- 服务器 / 凭据（对齐 agy-ssh 模型） ---------------- */
// 服务器只保存连接信息，密码统一存到 credentials.json，通过 credentialId 关联
function cleanServer(s, prev = null) {
  const name = String(s.name || "").trim();
  const proxyJump = s.proxyJump !== undefined ? String(s.proxyJump || "").trim() : String(prev?.proxyJump || "").trim();
  return {
    name,
    hostname: String(s.hostname || name).trim(),
    user: String(s.user || "").trim(),
    port: Number(s.port) || 22,
    identityFile: String(s.identityFile || ""),
    group: String(s.group || "默认").trim() || "默认",
    ...(proxyJump ? { proxyJump } : {}),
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
  // 目标允许可选引号与尾部 / 和 *，覆盖 "$HOME"、"${HOME}"、"~"、"//"、"$HOME"/* 等绕过形式
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?rm\b(?=.*\s(?:-[a-zA-Z]*[rR][a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*[rR]|--recursive\b.*--force\b|--force\b.*--recursive\b|-r\s+-f|-f\s+-r))(?:\s+--(?!\S))?.*\s+(?:["']?(?:[\\/\\\\]\*?|\*|~|\$HOME|\$\{HOME\})["']?\/?\*?)(?:\s|$|[;&|])/i, reason: "rm-root-or-wildcard" },
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?mkfs(?:\.[a-z0-9]+)?\b/i, reason: "mkfs" },
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?wipefs\b/i, reason: "wipefs" },
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?parted\b.*\bmklabel\b/i, reason: "parted-mklabel" },
  { re: /\bdd\b.*\bof=\/dev\/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|xvd[a-z]|hd[a-z]|mmcblk\d+|disk)/i, reason: "dd-raw-device" },
  { re: />\s*\/dev\/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|xvd[a-z]|hd[a-z]|mmcblk\d+|disk)/i, reason: "redirect-raw-device" },
  { re: /([a-zA-Z_:$][a-zA-Z0-9_]*)\s*\(\s*\)\s*\{[^}]*\1\s*\|\s*\1\s*&/i, reason: "fork-bomb" },
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?chmod\b(?=.*\s(?:-R|--recursive)\b)(?=.*\b0?777\b).*\s+\/(?:\s|$|[;&|])/i, reason: "chmod-777-root" },
  { re: /(?:^|[;&|\n]\s*)(?:sudo\s+)?(?:shutdown|reboot|poweroff|halt|telinit\s+0|init\s+0|systemctl\s+(?:poweroff|halt|reboot))\b/i, reason: "power-control" },
];
function checkCommand(cmd) {
  for (const { re, reason } of DENY) if (re.test(cmd)) return reason;
  return null;
}

const MAX_STREAM_BUF_CHARS = 131072;
// 单个 HTTP 请求体上限：覆盖 10MB 文件传输的 base64（约 13.4MB）并留余量
const MAX_BODY_BYTES = 16 * 1024 * 1024;
function appendBounded(buf, chunk, maxChars = MAX_STREAM_BUF_CHARS) {
  const next = buf + chunk;
  if (next.length <= maxChars) return next;
  const head = 32768;
  const tail = maxChars - head;
  return `${next.slice(0, head)}\n...[buffer truncated]...\n${next.slice(-tail)}`;
}
function clampTimeout(val, def = 30000) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return def;
  return Math.max(1000, Math.min(600000, Math.floor(n)));
}
function shQuote(str) {
  return `'${String(str ?? "").replace(/'/g, "'\\''")}'`;
}
function audit(entry) {
  try { fs.appendFileSync(AUDIT_LOG, JSON.stringify({ at: Date.now(), ...entry }) + "\n"); } catch {}
}
// 审计日志裁剪：超过 MAX_AUDIT_BYTES 时丢弃最旧的行，只保留最近的尾部。
// 按行裁剪避免截断半行 JSON；启动与定时任务中调用，低频开销。
function pruneAuditLog() {
  try {
    const st = fs.statSync(AUDIT_LOG);
    if (st.size <= MAX_AUDIT_BYTES) return;
    const text = fs.readFileSync(AUDIT_LOG, "utf8");
    const lines = text.split(/\r?\n/);
    // 从尾部累加，保留不超过上限的最近记录
    let kept = 0;
    let keptBytes = 0;
    for (let i = lines.length - 1; i >= 0; i--) {
      const lb = lines[i].length + 1;
      if (keptBytes + lb > MAX_AUDIT_BYTES) break;
      keptBytes += lb;
      kept++;
    }
    if (kept >= lines.length) return;
    const tmp = AUDIT_LOG + ".trim." + randomUUID();
    fs.writeFileSync(tmp, lines.slice(lines.length - kept).join("\n") + "\n", "utf8");
    fs.renameSync(tmp, AUDIT_LOG);
  } catch (e) {
    console.error("[codex-ssh] 裁剪审计日志失败:", e.message);
  }
}
/* ---------------- 长期命令历史（按月 JSONL，按 MAX_HISTORY_* 限容） ---------------- */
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
  const at = Number(entry.at) || Date.now();
  appendHistory({ ...entry, at });
  // 增量并入内存缓存：appendHistory 已落盘，直接把新记录并入缓存并刷新签名，
  // 避免下次读取因文件 mtime 变化而全量重读重排所有月份文件（高频命令执行下收益明显）。
  // 命令按时间递增记录，新记录 at 最大，追加到末尾即保持升序；裁剪（pruneHistory）
  // 会改变文件 mtime，签名随之失配，下次读取自动从磁盘重建，缓存自愈。
  if (historyCacheLoaded) {
    historyCache.entries.push({ ...entry, at });
    historyCache.sig = historySignature();
  }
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
// 历史治理：把每个按月文件裁剪到上限条数，并删除超出保留月数的旧文件。
// 在启动与定时任务中调用，避免历史文件随时间无界增长。
function pruneHistory() {
  try {
    const now = new Date();
    const cutoff = new Date(now.getFullYear(), now.getMonth() - MAX_HISTORY_MONTHS + 1, 1);
    for (const file of historyFiles()) {
      const full = path.join(DATA_DIR, file);
      // 依据文件名解析月份，判断是否超出保留窗口
      const m = file.match(/^history-(\d{4})-(\d{2})\.jsonl$/);
      if (m) {
        const fileMonth = new Date(Number(m[1]), Number(m[2]) - 1, 1);
        if (fileMonth < cutoff) {
          try { fs.unlinkSync(full); } catch {}
          continue;
        }
      }
      // 裁剪当月文件：只保留最近的 MAX_HISTORY_PER_FILE 条
      let lines;
      try { lines = fs.readFileSync(full, "utf8").split(/\r?\n/); } catch { continue; }
      const kept = lines.filter((l) => l.trim());
      if (kept.length <= MAX_HISTORY_PER_FILE) continue;
      const trimmed = kept.slice(-MAX_HISTORY_PER_FILE);
      const tmp = full + ".trim." + randomUUID();
      fs.writeFileSync(tmp, trimmed.join("\n") + "\n", "utf8");
      fs.renameSync(tmp, full);
    }
  } catch (e) {
    console.error("[codex-ssh] 裁剪历史失败:", e.message);
  }
}
function historyFiles() {
  try {
    return fs.readdirSync(DATA_DIR).filter((f) => HISTORY_FILE_RE.test(f)).sort();
  } catch {
    return [];
  }
}
// 全量历史缓存：以「文件名 + mtime + size」作为签名，任一文件变化即重建，
// 避免 /api/status 每 10s、/api/history 每次请求都全量重读重排。
let historyCache = { sig: "", entries: [] };
let historyCacheLoaded = false; // 缓存是否已构建（供 recordHistory 做增量并入）
function historySignature() {
  return historyFiles()
    .map((f) => {
      try {
        const st = fs.statSync(path.join(DATA_DIR, f));
        return f + ":" + st.mtimeMs + ":" + st.size;
      } catch { return f + ":0:0"; }
    })
    .join("|");
}
function loadAllHistory() {
  const sig = historySignature();
  if (historyCache.sig === sig) return historyCache.entries;
  const list = [];
  for (const file of historyFiles()) {
    let text = "";
    try { text = fs.readFileSync(path.join(DATA_DIR, file), "utf8"); } catch { continue; }
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try { list.push(JSON.parse(line)); } catch { /* 跳过损坏行 */ }
    }
  }
  list.sort((a, b) => (a.at || 0) - (b.at || 0));
  historyCache = { sig, entries: list };
  historyCacheLoaded = true;
  return list;
}
function readHistory(opts = {}) {
  const { server, search, success, source, since, limit = 500, offset = 0 } = opts;
  const q = String(search || "").toLowerCase();
  const srv = String(server || "").toLowerCase();
  const wantSuccess = success === true || success === "true" || success === "1";
  const list = loadAllHistory().filter((h) => {
    if (srv && !String(h.server || "").toLowerCase().includes(srv)) return false;
    if (q && !String(h.command || "").toLowerCase().includes(q)) return false;
    if (success !== undefined && success !== null && success !== "" && !!h.ok !== wantSuccess) return false;
    if (source && String(h.source || "") !== source) return false;
    if (since && Number(h.at) < Number(since)) return false;
    return true;
  });
  const n = Math.max(1, Number(limit) || 500);
  const end = Math.max(0, list.length - Math.max(0, Number(offset) || 0));
  return list.slice(Math.max(0, end - n), end);
}
function countHistory() {
  return loadAllHistory().length;
}
migrateLegacyHistory();
pruneHistory();
pruneAuditLog();
// 定时裁剪历史与审计日志，避免长时间运行下无界增长（每小时一次，低频开销）
setInterval(() => { pruneHistory(); pruneAuditLog(); }, 60 * 60 * 1000);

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

let knownHostsCache = null;
let knownHostsMtime = -1;
// 加载 known_hosts 缓存；文件 mtime 变化（含被外部修改）时重新读取，避免陈旧缓存
function loadKnownHosts() {
  try {
    const st = fs.statSync(KNOWN_HOSTS_FILE);
    if (knownHostsCache && st.mtimeMs === knownHostsMtime) return knownHostsCache;
    knownHostsCache = readJson(KNOWN_HOSTS_FILE, {});
    knownHostsMtime = st.mtimeMs;
    return knownHostsCache;
  } catch {
    return knownHostsCache || {};
  }
}
function matchKnownHostPattern(patternField, host, port = 22) {
  const pNum = Number(port) || 22;
  const target = pNum === 22 ? host : `[${host}]:${pNum}`;
  const alt22 = pNum === 22 ? `[${host}]:22` : null;
  for (const rawEntry of patternField.split(",")) {
    const entry = rawEntry.trim();
    if (!entry) continue;
    if (entry.startsWith("|1|")) {
      const segs = entry.split("|");
      if (segs.length === 4) {
        try {
          const salt = Buffer.from(segs[2], "base64");
          if (createHmac("sha1", salt).update(target).digest("base64") === segs[3]) return true;
          if (alt22 && createHmac("sha1", salt).update(alt22).digest("base64") === segs[3]) return true;
        } catch {}
      }
    } else if (entry === target || (alt22 && entry === alt22)) {
      return true;
    }
  }
  return false;
}

function createHostVerifier(host, port = 22) {
  const pNum = Number(port) || 22;
  const hostId = `${host}:${pNum}`;
  return (key) => {
    try {
      const buf = Buffer.isBuffer(key) ? key : Buffer.from(String(key));
      const fp = createHash("sha256").update(buf).digest("base64");
      const rawB64 = buf.toString("base64");
      loadKnownHosts();
      if (knownHostsCache[hostId]) {
        const ok = knownHostsCache[hostId] === fp;
        if (!ok) console.warn(`[codex-ssh] 主机密钥指纹不匹配 (${hostId})，已拒绝连接！`);
        return ok;
      }
      const sysKh = path.join(os.homedir(), ".ssh", "known_hosts");
      if (fs.existsSync(sysKh)) {
        let matchedAny = false;
        for (const line of fs.readFileSync(sysKh, "utf8").split(/\r?\n/)) {
          const t = line.trim();
          if (!t || t.startsWith("#")) continue;
          const parts = t.split(/\s+/);
          if (parts.length < 3) continue;
          if (matchKnownHostPattern(parts[0], host, pNum)) {
            matchedAny = true;
            if (parts[2] === rawB64) {
              knownHostsCache[hostId] = fp;
              writeJson(KNOWN_HOSTS_FILE, knownHostsCache);
              return true;
            }
          }
        }
        if (matchedAny) {
          console.warn(`[codex-ssh] 主机密钥与 ~/.ssh/known_hosts 不匹配 (${hostId})，已拒绝连接！`);
          return false;
        }
      }
      knownHostsCache[hostId] = fp;
      writeJson(KNOWN_HOSTS_FILE, knownHostsCache);
      return true;
    } catch (e) {
      console.error("[codex-ssh] hostVerifier 异常:", e.message);
      return false;
    }
  };
}

function resolveAuth(server, cred) {
  if (server?.proxyJump) {
    throw new Error(`当前版本暂不支持 ProxyJump (${server.proxyJump}) 直连，请配置直连地址或本地端口转发`);
  }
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

  const host = server.hostname || server.name;
  const port = Number(server.port) || 22;
  const auth = {
    host,
    port,
    username: (cred && cred.username) || server.user || "",
    hostVerifier: createHostVerifier(host, port),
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
    this.connectGen = 0;
    this._cancelPendingInit = null;
  }

  async connect() {
    if (this.closed || this.state === "closed") throw new Error("会话已关闭");
    if (this.state === "connected" && this.stream && this.client) return;
    const myGen = ++this.connectGen;
    this.state = "connecting";
    const auth = resolveAuth(this.serverConfig, this.cred);
    return new Promise((resolve, reject) => {
      const client = new Client();
      this.client = client;
      let settled = false;
      const failConnect = (err) => {
        if (settled) return;
        settled = true;
        this._cancelPendingInit = null;
        clearTimeout(connectTimer);
        try { client.end(); } catch {}
        if (this.client === client) this.client = null;
        reject(err);
      };
      this._cancelPendingInit = () => failConnect(new Error("会话已关闭"));
      const connectTimer = setTimeout(() => {
        if (!this.closed) this.state = "error";
        failConnect(new Error("SSH 连接超时 (15s)"));
      }, 15000);

      // 服务器只开 keyboard-interactive 时也能用密码登录
      if (auth.password) {
        client.on("keyboard-interactive", (name, instructions, lang, prompts, finish) => {
          finish((prompts || []).map(() => auth.password));
        });
      }

      client.on("ready", () => {
        if (this.closed || myGen !== this.connectGen) return failConnect(new Error("会话已关闭"));
        // 明确不申请 PTY：没有回显、没有提示符，读到的就是命令本身的输出，跟管道里的 Linux 输出一致
        client.shell(false, (err, stream) => {
          if (err) {
            if (!this.closed) this.state = "error";
            return failConnect(new Error(friendlySshError(err)));
          }
          if (this.closed || myGen !== this.connectGen) {
            try { stream.end(); } catch {}
            return failConnect(new Error("会话已关闭"));
          }

          // 直接在底层 stream 同步初始化哨兵，绝不走 this.run() 队列，防止重连时死锁
          const initMark = "__CY_INIT_" + randomUUID().slice(0, 8) + "__";
          let initBuf = "";
          let initDone = false;
          const finishInit = (cwdVal) => {
            if (initDone) return;
            initDone = true;
            clearTimeout(initTimer);
            stream.removeListener("data", onInitData);
            if (this.closed || myGen !== this.connectGen) {
              try { stream.end(); } catch {}
              return failConnect(new Error("会话已关闭"));
            }
            if (settled) return;
            settled = true;
            clearTimeout(connectTimer);
            this._cancelPendingInit = null;
            this.buffer = "";
            if (cwdVal) this.cwd = cwdVal;
            this.stream = stream;
            this.state = "connected";
            this.lastActiveAt = Date.now();
            stream.on("data", (d) => {
              if (myGen !== this.connectGen || this.stream !== stream) return;
              this._onData(d);
            });
            stream.stderr.on("data", (d) => {
              if (myGen !== this.connectGen || this.stream !== stream) return;
              this._onData(d);
            });
            stream.on("close", () => {
              if (myGen !== this.connectGen || this.stream !== stream) return;
              this._onStreamClose();
            });
            clearInterval(this.keepalive);
            this.keepalive = setInterval(() => {
              try { client.sendKeepalive(); } catch {}
            }, 15000);
            setImmediate(() => this._drain());
            resolve(this);
          };
          const initTimer = setTimeout(() => finishInit(null), 5000);
          this._cancelPendingInit = () => {
            clearTimeout(initTimer);
            stream.removeListener("data", onInitData);
            try { stream.end(); } catch {}
            failConnect(new Error("会话已关闭"));
          };
          const onInitData = (d) => {
            initBuf = appendBounded(initBuf, d.toString("utf8"));
            const marker = initMark + ":";
            const idx = initBuf.indexOf(marker);
            if (idx !== -1) {
              const rest = initBuf.slice(idx + marker.length);
              const nl = rest.indexOf("\n");
              if (nl !== -1) finishInit(rest.slice(0, nl).trim());
            }
          };
          stream.on("data", onInitData);
          try { stream.write(`printf "\\n${initMark}:%s\\n" "$PWD"\n`); } catch { finishInit(null); }
        });
      });

      client.on("error", (err) => {
        if (myGen !== this.connectGen || (this.client && this.client !== client)) return;
        if (!settled) {
          if (!this.closed) this.state = "error";
          failConnect(new Error(friendlySshError(err)));
        } else {
          console.error("[codex-ssh] SSH 错误:", err.message);
        }
      });
      client.on("close", () => {
        if (myGen !== this.connectGen || (this.client && this.client !== client)) return;
        if (!settled) {
          if (!this.closed) this.state = "disconnected";
          failConnect(new Error("SSH 连接在就绪前关闭"));
        } else {
          this._onStreamClose();
        }
      });

      try { client.connect(auth); } catch (e) {
        if (!this.closed) this.state = "error";
        failConnect(new Error(friendlySshError(e)));
      }
    });
  }

  _onData(data) {
    const text = data.toString("utf8");
    this.buffer = appendBounded(this.buffer, text);
    this.lastActiveAt = Date.now();
    this._processBuffer();
  }

  _processBuffer() {
    const cur = this.current;
    if (!cur) return;
    const m = cur.doneRe.exec(this.buffer);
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

  async ensureReady() {
    if (this.closed || this.state === "closed") throw new Error("会话已关闭");
    if (this.state === "connected" && this.stream) return;
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.client) { try { this.client.end(); } catch {} this.client = null; }
    await this.connect();
  }

  run(cmd, timeout = 30000) {
    return new Promise((resolve) => {
      const id = randomUUID().slice(0, 8);
      this.queue.push({
        id, cmd, timeout, resolve, startAt: Date.now(),
        // 预计算结束标记正则，避免每个数据事件都重新编译
        doneRe: new RegExp("\\n?" + DONE_MARK + id + "_(\\d+)_([\\s\\S]*?)__END\\r?\\n?"),
      });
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
        const timedOutOut = stripEchoAndPrompt(cleanTerminalText(this.buffer), task.cmd);
        this.current = null;
        this.busy = false;
        this.buffer = "";
        try { if (this.stream) this.stream.close(); } catch {}
        try { if (this.client) this.client.end(); } catch {}
        this.stream = null;
        this.client = null;
        if (!this.closed) {
          this.state = "disconnected";
          // 超时会主动拆掉连接，_onStreamClose 因 stream 已置空而被跳过，这里显式安排重连
          clearTimeout(this.reconnectTimer);
          this.reconnectTimer = setTimeout(async () => {
            try { await this.connect(); } catch (e) { console.error("[codex-ssh] 重连失败:", e.message); }
          }, 2000);
        }
        task.resolve({
          ok: false, code: -1, stdout: timedOutOut,
          stderr: `命令超时（${Math.round((task.timeout || 30000) / 1000)}s），已重置会话流`, cwd: this.cwd, ms,
          command: task.cmd, session: this.id,
        });
        setImmediate(() => this._drain());
      }
    }, clampTimeout(task.timeout));
  }

  close() {
    this.closed = true;
    this.state = "closed";
    this.connectGen++;
    if (this._cancelPendingInit) {
      try { this._cancelPendingInit(); } catch {}
      this._cancelPendingInit = null;
    }
    clearInterval(this.keepalive);
    clearTimeout(this.reconnectTimer);
    const pending = [];
    if (this.current) {
      clearTimeout(this.current.timer);
      pending.push(this.current);
    }
    for (const t of this.queue) {
      if (t !== this.current) pending.push(t);
    }
    this.current = null;
    this.busy = false;
    this.queue = [];
    for (const t of pending) {
      try {
        t.resolve({
          ok: false, code: -1, stdout: "", stderr: "会话已关闭",
          cwd: this.cwd, ms: Date.now() - t.startAt, command: t.cmd, session: this.id,
        });
      } catch {}
    }
    if (this.stream) { try { this.stream.end(); } catch {} this.stream = null; }
    if (this.client) { try { this.client.end(); } catch {} this.client = null; }
  }
}

/* ---------------- 会话池 ---------------- */
const SESSION_POOL = new Map();
const SESSION_ALIAS = new Map();   // 短别名（s1、s2…）-> 完整 session id
const SESSION_ID_ALIAS = new Map(); // 完整 session id -> 短别名（反向索引，O(1) 查找）

// 给新会话分配一个稳定短别名，方便 MCP 侧少传长 id
function nextAlias() {
  let n = 1;
  while (SESSION_ALIAS.has("s" + n)) n++;
  return "s" + n;
}
function bindAlias(alias, id) {
  if (alias) {
    SESSION_ALIAS.set(String(alias), id);
    SESSION_ID_ALIAS.set(id, String(alias));
  }
}
function unbindAlias(id) {
  const alias = SESSION_ID_ALIAS.get(id);
  if (alias) {
    SESSION_ALIAS.delete(alias);
    SESSION_ID_ALIAS.delete(id);
  } else {
    for (const [a, target] of SESSION_ALIAS) if (target === id) SESSION_ALIAS.delete(a);
  }
}
function aliasForId(id) {
  return SESSION_ID_ALIAS.get(id) || "";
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

function closeSessionsByServer(serverName) {
  let count = 0;
  for (const [id, s] of [...SESSION_POOL.entries()]) {
    if (s.serverName === serverName) {
      try { s.close(); } catch {}
      SESSION_POOL.delete(id);
      unbindAlias(id);
      count++;
    }
  }
  return count;
}

function renameSessionsServer(oldName, nextCfg) {
  for (const s of SESSION_POOL.values()) {
    if (s.serverName === oldName) {
      s.serverName = nextCfg.name;
      s.serverConfig = nextCfg;
    }
  }
}

const IDLE_TIMEOUT_MS = Number(process.env.CODEX_SSH_IDLE_TIMEOUT_MS ?? 30 * 60 * 1000);
if (IDLE_TIMEOUT_MS > 0) {
  const reaper = setInterval(() => {
    const now = Date.now();
    for (const [id, s] of [...SESSION_POOL.entries()]) {
      if (!s.busy && now - s.lastActiveAt > IDLE_TIMEOUT_MS) {
        try { s.close(); } catch {}
        SESSION_POOL.delete(id);
        unbindAlias(id);
      }
    }
  }, 5 * 60 * 1000);
  if (typeof reaper.unref === "function") reaper.unref();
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
        stream.on("data", (d) => { out = appendBounded(out, d.toString("utf8")); });
        stream.stderr.on("data", (d) => { errBuf = appendBounded(errBuf, d.toString("utf8")); });
        stream.on("close", (code) => finish({
          ok: code === 0, code: code ?? -1,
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

// 在一条已建立的 SSH 连接上执行单条命令（复用于批量，避免每条命令新建连接）。
function execOnClient(client, command, timeout) {
  return new Promise((resolve) => {
    let done = false;
    let stream = null;
    const started = Date.now();
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ ...r, ms: Date.now() - started });
    };
    const timer = setTimeout(() => {
      try { if (stream) stream.close(); } catch {}
      finish({ ok: false, code: -1, stdout: "", stderr: `命令超时（${Math.round(timeout / 1000)}s）` });
    }, clampTimeout(timeout));
    try {
      client.exec(command, (err, s) => {
        if (err) return finish({ ok: false, code: -1, stdout: "", stderr: friendlySshError(err) });
        stream = s;
        let out = "", errBuf = "";
        stream.on("data", (d) => { out = appendBounded(out, d.toString("utf8")); });
        stream.stderr.on("data", (d) => { errBuf = appendBounded(errBuf, d.toString("utf8")); });
        stream.on("close", (code) => finish({
          ok: code === 0, code: code ?? -1,
          stdout: cleanTerminalText(out), stderr: cleanTerminalText(errBuf),
        }));
      });
    } catch (e) {
      finish({ ok: false, code: -1, stdout: "", stderr: friendlySshError(e) });
    }
  });
}

// 批量执行：整批共用一条 SSH 连接，逐条 exec 并各自返回退出码，保持命令顺序。
// 连接建立失败会抛错；连接中途断开则剩余命令标记为失败。
async function runBatchOnConnection(auth, wrappedCommands, perTimeout) {
  const results = [];
  const client = new Client();
  let connGone = false;
  if (auth.password) {
    client.on("keyboard-interactive", (n, i, l, prompts, cb) => cb((prompts || []).map(() => auth.password)));
  }
  await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, arg) => { if (settled) return; settled = true; clearTimeout(timer); fn(arg); };
    const timer = setTimeout(() => finish(reject, new Error("SSH 连接超时 (15s)")), 15000);
    client.on("ready", () => finish(resolve));
    client.on("error", (e) => finish(reject, new Error(friendlySshError(e))));
    try { client.connect(auth); } catch (e) { finish(reject, new Error(friendlySshError(e))); }
  });
  client.on("close", () => { connGone = true; });
  client.on("error", () => { connGone = true; });
  try {
    for (let i = 0; i < wrappedCommands.length; i++) {
      if (connGone) {
        results.push({ index: i, command: wrappedCommands[i], ok: false, code: -1, stdout: "", stderr: "SSH 连接已断开", ms: 0 });
        continue;
      }
      const one = await execOnClient(client, wrappedCommands[i], perTimeout);
      results.push({ index: i, command: wrappedCommands[i], ...one });
    }
  } finally {
    try { client.end(); } catch {}
  }
  return results;
}

function modeToPerms(mode, isDir, isSym) {
  const typeChar = isDir ? "d" : (isSym ? "l" : "-");
  const chars = ["---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"];
  return typeChar + chars[(mode >> 6) & 7] + chars[(mode >> 3) & 7] + chars[mode & 7];
}

function formatMtime(sec) {
  if (!sec || isNaN(sec)) return "";
  const d = new Date(Number(sec) * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function sortFileItems(items) {
  return items.sort((a, b) => {
    if (a.type === "dir" && b.type !== "dir") return -1;
    if (a.type !== "dir" && b.type === "dir") return 1;
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
  });
}

function openSftpOnClient(client) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; reject(new Error("打开 SFTP 子系统超时 (15s)")); }
    }, 15000);
    const finish = (err, handle) => {
      if (settled) { try { handle?.end(); } catch {} return; }
      settled = true;
      clearTimeout(timer);
      if (err) { try { handle?.end(); } catch {} reject(err); }
      else resolve(handle);
    };
    try { client.sftp(finish); } catch (err) { finish(err); }
  });
}

async function getSftpContext(serverName, rawBody = {}) {
  const srv = ensureServers().find((s) => s.name === serverName);
  if (!srv) throw Object.assign(new Error(`服务器未找到: ${serverName}`), { statusCode: 404 });

  const requestedId = rawBody.session || rawBody.sessionId;
  let session = requestedId ? findSession(requestedId) : null;
  if (!session && !requestedId) {
    for (const s of SESSION_POOL.values()) {
      if (s.serverName === serverName && s.state === "connected" && s.client) {
        session = s;
        break;
      }
    }
  }
  if (session && session.state === "connected" && session.client) {
    const sftp = await openSftpOnClient(session.client);
    return { srv, session, sftp, ownedClient: null };
  }

  const { credential: cred, error: credErr } = connectionCredential(srv, rawBody);
  if (credErr) throw Object.assign(new Error(credErr), { statusCode: 400 });
  const auth = resolveAuth(srv, cred);
  const client = await new Promise((resolve, reject) => {
    const c = new Client();
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) { try { c.end(); } catch {} reject(err); }
      else resolve(c);
    };
    const timer = setTimeout(() => finish(new Error("SSH 连接超时 (15s)")), 15000);
    if (auth.password) {
      c.on("keyboard-interactive", (n, i, l, prompts, cb) => cb((prompts || []).map(() => auth.password)));
    }
    c.on("ready", () => finish(null));
    c.on("error", (err) => finish(new Error(friendlySshError(err))));
    try { c.connect(auth); } catch (err) { finish(new Error(friendlySshError(err))); }
  });
  try {
    const sftp = await openSftpOnClient(client);
    return { srv, session: null, sftp, ownedClient: client };
  } catch (err) {
    try { client.end(); } catch {}
    throw err;
  }
}

function sftpRealpath(sftp, targetPath) {
  return new Promise((resolve) => {
    sftp.realpath(targetPath || ".", (err, absPath) => {
      if (err || !absPath) resolve(targetPath || ".");
      else resolve(absPath);
    });
  });
}

function sftpRealpathStrict(sftp, targetPath) {
  return new Promise((resolve, reject) => {
    sftp.realpath(targetPath, (err, absPath) => {
      if (err) return reject(err);
      if (!absPath || !absPath.startsWith("/")) return reject(new Error("远程路径解析失败"));
      resolve(absPath);
    });
  });
}

async function resolveRemotePath(sftp, session, inputPath) {
  let p = String(inputPath ?? "");
  if (!p) p = (session && session.cwd && session.cwd !== "~") ? session.cwd : ".";
  if (p === "~") return await sftpRealpath(sftp, ".");
  if (p.startsWith("~/")) {
    const home = await sftpRealpath(sftp, ".");
    p = home.replace(/\/+$/, "") + "/" + p.slice(2);
  }
  return p;
}

// 校验作为子项的目录/文件名，防止绝对路径与 .. 逃逸出目标目录
function safeChildName(name) {
  const n = String(name ?? "").trim();
  if (!n) return { error: "名称不能为空" };
  if (n === "." || n === ".." || n.startsWith("/") || n.includes("/") || n.includes("\\")) {
    return { error: "名称不能是绝对路径，也不能包含路径分隔符或 . / .." };
  }
  return { value: n };
}

async function resolveDeletionTarget(sftp, session, inputPath) {
  const expanded = (await resolveRemotePath(sftp, session, inputPath)).replace(/\/+$/, "");
  const slash = expanded.lastIndexOf("/");
  const name = expanded.slice(slash + 1);
  if (!name || name === "." || name === "..") {
    throw Object.assign(new Error("禁止删除根目录或以 . / .. 结尾的路径"), { statusCode: 400 });
  }
  const parent = slash < 0 ? "." : (expanded.slice(0, slash) || "/");
  const realParent = await sftpRealpathStrict(sftp, parent);
  return realParent.replace(/\/+$/, "") + "/" + name;
}

function readSftpFileBounded(sftp, remotePath, maxBytes, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    let settled = false, handle = null, total = 0;
    const chunks = [];
    const closeHandle = (h) => { try { sftp.close(h, () => {}); } catch {} };
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (handle) { closeHandle(handle); handle = null; }
      chunks.length = 0;
      if (err) reject(err); else resolve(data);
    };
    const tooLarge = () => Object.assign(new Error(`文件超过在线读取限制 (${Math.round(maxBytes / (1024 * 1024))}MB)`), { statusCode: 413 });
    const timer = setTimeout(() => finish(Object.assign(new Error(`读取文件超时 (${Math.ceil(timeoutMs / 1000)}s)`), { statusCode: 504 })), timeoutMs);
    const readNext = () => {
      if (settled) return;
      const buffer = Buffer.alloc(Math.min(65536, maxBytes - total + 1));
      try {
        sftp.read(handle, buffer, 0, buffer.length, total, (err, bytesRead) => {
          if (settled) return;
          if (err) return finish(err);
          if (!Number.isInteger(bytesRead) || bytesRead < 0 || bytesRead > buffer.length) {
            return finish(new Error("SFTP 返回无效的读取长度"));
          }
          if (bytesRead === 0) return finish(null, Buffer.concat(chunks, total));
          if (total + bytesRead > maxBytes) return finish(tooLarge());
          chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
          total += bytesRead;
          readNext();
        });
      } catch (err) { finish(err); }
    };
    try {
      sftp.open(remotePath, "r", (err, opened) => {
        if (settled) { if (opened) closeHandle(opened); return; }
        if (err) return finish(err);
        handle = opened;
        try {
          sftp.fstat(handle, (statErr, stats) => {
            if (settled) return;
            if (statErr) return finish(statErr);
            const isFile = typeof stats.isFile === "function"
              ? stats.isFile() : ((stats.mode & 0o170000) === 0o100000);
            if (!isFile) return finish(Object.assign(new Error("仅支持读取普通文件"), { statusCode: 400 }));
            if (stats.size > maxBytes) return finish(tooLarge());
            readNext();
          });
        } catch (err) { finish(err); }
      });
    } catch (err) { finish(err); }
  });
}

async function listRemoteFiles(serverName, targetPath, rawBody = {}) {
  const srv = ensureServers().find((s) => s.name === serverName);
  if (!srv) throw Object.assign(new Error(`服务器未找到: ${serverName}`), { statusCode: 404 });
  let ctx;
  try {
    ctx = await getSftpContext(serverName, rawBody);
    const { session, sftp } = ctx;
    const resolvedInput = await resolveRemotePath(sftp, session, targetPath);
    const absPath = await sftpRealpath(sftp, resolvedInput);
    const list = await new Promise((resolve, reject) => {
      sftp.readdir(absPath, (err, entries) => (err ? reject(err) : resolve(entries || [])));
    });
    const items = [];
    for (const item of list) {
      const name = item.filename;
      if (!name || name === "." || name === "..") continue;
      const attrs = item.attrs || {};
      const mode = attrs.mode || 0;
      const isDir = typeof attrs.isDirectory === "function" ? attrs.isDirectory() : ((mode & 0o170000) === 0o040000);
      const isSym = typeof attrs.isSymbolicLink === "function" ? attrs.isSymbolicLink() : ((mode & 0o170000) === 0o120000);
      const longnamePerms = item.longname ? item.longname.split(/\s+/)[0] : "";
      const permissions = (longnamePerms && longnamePerms.length >= 10) ? longnamePerms.slice(0, 10) : modeToPerms(mode, isDir, isSym);
      items.push({
        name,
        type: isDir ? "dir" : "file",
        size: Number(attrs.size || 0),
        mtime: formatMtime(attrs.mtime),
        permissions,
      });
    }
    return { ok: true, path: absPath, items: sortFileItems(items) };
  } catch (sftpErr) {
    if (sftpErr?.statusCode >= 400 && sftpErr.statusCode < 500) throw sftpErr;
    const { credential: cred, error } = connectionCredential(srv, rawBody);
    if (error) throw new Error(error);
    const rawTarget = String(targetPath ?? "") || "~";
    const cdExpr = (rawTarget === "~")
      ? "cd ~"
      : (rawTarget.startsWith("~/") ? `cd ~/${shQuote(rawTarget.slice(2))}`
        : `cd ${shQuote(rawTarget.startsWith("/") ? rawTarget : "./" + rawTarget)}`);
    const cmd = `(${cdExpr} && pwd && (ls -la --time-style=+%Y-%m-%d_%H:%M 2>/dev/null || ls -la))`;
    const r = await execOnce(srv, cmd, 15000, {}, cred);
    if (!r.ok) throw new Error(r.stderr || sftpErr.message || "读取目录失败");
    const lines = r.stdout.split(/\r?\n/).filter(Boolean);
    const resolvedPath = lines.shift() || rawTarget;
    const items = [];
    for (const line of lines) {
      if (line.startsWith("total ")) continue;
      const m = line.match(/^([dlcbps-][rwxstST-]{9}\+?)\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\d{4}-\d{2}-\d{2}_\d{2}:\d{2}|\w+\s+\d+\s+[\d:]+)\s+(.+)$/);
      if (!m) continue;
      const perms = m[1].slice(0, 10);
      const size = Number(m[2]) || 0;
      const mtime = m[3].replace("_", " ");
      let name = m[4];
      if (perms.startsWith("l") && name.includes(" -> ")) name = name.split(" -> ")[0];
      if (name === "." || name === "..") continue;
      items.push({ name, type: perms.startsWith("d") ? "dir" : "file", size, mtime, permissions: perms });
    }
    return { ok: true, path: resolvedPath, items: sortFileItems(items) };
  } finally {
    try { ctx?.sftp?.end(); } catch {}
    try { ctx?.ownedClient?.end(); } catch {}
  }
}

/* ---------------- HTTP API ---------------- */
const START_AT = Date.now();

function json(res, obj, status = 200) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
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
  let bodyTooLarge = false;
  req.on("data", (c) => {
    if (bodyTooLarge) return;
    body += c;
    if (body.length > MAX_BODY_BYTES) {
      body = body.slice(0, MAX_BODY_BYTES);
      bodyTooLarge = true;
    }
  });
  req.on("end", async () => {
    if (bodyTooLarge) return json(res, { ok: false, error: "请求体过大（上限 " + Math.round(MAX_BODY_BYTES / (1024 * 1024)) + "MB）" }, 413);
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
          const i = list.findIndex((x) => x.name === oldName);
          const s = cleanServer(b, i >= 0 ? list[i] : null);
          if (!oldName || !s.name) r = { ok: false, error: "请填写服务器名称" };
          else if (s.port < 1 || s.port > 65535) r = { ok: false, error: "端口需在 1-65535 之间" };
          else if (i < 0) r = { ok: false, error: "未找到服务器: " + oldName };
          else if (s.name !== oldName && list.some((x) => x.name === s.name)) r = { ok: false, error: "服务器名称已存在" };
          else {
            const prev = list[i];
            const next = { ...prev, ...s };
            // 添加/编辑表单不再暴露私钥路径，未提交时保留原值
            if (!Object.prototype.hasOwnProperty.call(b, "identityFile")) {
              next.identityFile = prev.identityFile || "";
            }
            // 允许显式清除 credentialId（选择“不使用已保存凭据”）
            if (Object.prototype.hasOwnProperty.call(b, "credentialId")) {
              if (b.credentialId) next.credentialId = String(b.credentialId);
              else delete next.credentialId;
            }
            const connChanged =
              prev.hostname !== next.hostname ||
              Number(prev.port || 22) !== Number(next.port || 22) ||
              (prev.user || "") !== (next.user || "") ||
              (prev.identityFile || "") !== (next.identityFile || "") ||
              (prev.credentialId || "") !== (next.credentialId || "") ||
              (prev.proxyJump || "") !== (next.proxyJump || "");
            list[i] = next;
            saveServers(list);
            if (connChanged) closeSessionsByServer(oldName);
            else renameSessionsServer(oldName, next);
            audit({ action: "server-edit", from: oldName, to: s.name, group: s.group, connChanged });
            r = { ok: true, server: next, servers: list };
          }
        } else if (method === "delete") {
          const name = String(b.name || "").trim();
          const list = ensureServers().filter((s) => s.name !== name);
          saveServers(list);
          closeSessionsByServer(name);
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
            const full = cwd ? `cd ${shQuote(cwd)} && ${command}` : command;
            let result;
            try {
              result = await execOnce(name, full, clampTimeout(timeout), b);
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
        // 只读判定：
        // - 重定向到文件（>、>>、| tee）与 find -delete 视为写操作；但 2>&1 这类仅重定向 stderr 的不算。
        // - 写操作动词（rm/mv/cp/...、sudo、apt、git commit 等）在命令开头、分号/&/竖线/换行
        //   之后，以及圆括号、反引号、-exec、xargs 之后都拦截——覆盖裸子 shell、命令替换、
        //   进程替换、find -exec rm、xargs rm 等绕过形式，否则这些会绕过只读限制执行写操作。
        //   避免把 grep rm、$(date)、(cd x && ls)、find -name、find -exec echo 等只读命令误杀。
        const READONLY_WRITE_RE = /(>>?(?!&)|\|\s*tee\b|-delete\b)|(?:^|[;&|\n(]\s*|`\s*|-exec\s+|xargs(?:\s+-[^\s]+)*\s+)(?:rm|mv|cp|dd|mkdir|rmdir|touch|chmod|chown|ln|truncate|sed\s+-i|git\s+(?:commit|push|reset|checkout|merge|rebase|clean|stash\s+drop)|apt(?:-get)?|yum|dnf|pip\s+install|npm\s+i(?:nstall)?|kill|pkill|systemctl|service|sudo)\b/i;

        if (!name) r = { ok: false, error: "缺少 server 参数" };
        else if (!commands.length) r = { ok: false, error: "缺少 commands 参数（数组）" };
        else if (commands.length > 50) r = { ok: false, error: "一次最多 50 条命令" };
        else {
          const srv = ensureServers().find((s) => s.name === name);
          if (!srv) r = { ok: false, error: "服务器未配置: " + name };
          else {
            const rawCommands = commands.map((c) => String(c));
            const blocked = rawCommands
              .map((c, i) => ({ i, c }))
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
              // 解析一次凭据，整批复用同一条 SSH 连接
              const { credential: cred, error: credErr } = connectionCredential(srv, b);
              if (credErr) r = { ok: false, error: credErr };
              else {
                try {
                  const auth = resolveAuth(srv, cred);
                  const cwd = String(b.cwd || "").trim();
                  const wrapped = rawCommands.map((cmd) => cwd ? `cd ${shQuote(cwd)} && ${cmd}` : cmd);
                  const batchResults = await runBatchOnConnection(auth, wrapped, clampTimeout(b.timeout));
                  for (let i = 0; i < batchResults.length; i++) {
                    const one = batchResults[i];
                    const cmd = rawCommands[i];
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
                      server: name, command: cmd, cwd, ok: one.ok, code: one.code,
                      duration: one.ms || 0, source, tool, batch: true,
                      ...(one.ok ? {} : { error: String(one.stderr || "").slice(0, 1000) }),
                    });
                    audit({ type: "batch", server: name, command: cmd, ok: one.ok, code: one.code, ms: one.ms || 0, source, tool });
                    if (source !== "panel") {
                      pushConsole({
                        source, tool, kind: "batch", server: name,
                        command: cmd, cwd,
                        stdout: one.stdout || "", stderr: one.stderr || "",
                        ok: one.ok, code: one.code, ms: one.ms || 0,
                        batchIndex: i + 1, batchSize: rawCommands.length,
                      });
                    }
                  }
                  r = { ok: true, total: results.length, failed, results };
                } catch (e) {
                  r = { ok: false, error: e.message, results };
                }
              }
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
              const alias = String(b.alias || "").trim().replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 16) || nextAlias();
              if (alias.toLowerCase() === "all" || SESSION_ALIAS.has(alias)) {
                r = { ok: false, error: `无效或已存在的会话别名: ${alias}` };
              } else {
                bindAlias(alias, id);
                const sess = new PersistentSession(id, srv, cred, b.name || alias);
                try {
                  await sess.connect();
                  SESSION_POOL.set(id, sess);
                  r = { ok: true, session: id, alias, cwd: sess.cwd };
                  if (String(b.source || "") !== "panel") {
                    pushConsole({
                      source: String(b.source || "codex"), tool: String(b.tool || "ssh_session_start"),
                      kind: "connect", server: srv.name, session: id, alias, cwd: sess.cwd,
                      command: "", stdout: "", stderr: "", ok: true, code: 0, ms: 0,
                    });
                  }
                } catch (e) {
                  unbindAlias(id);
                  r = { ok: false, error: "会话创建失败: " + e.message };
                }
              }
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
            const result = await sess.run(b.command, clampTimeout(b.timeout));
            recordHistory({
              server: sess.serverName, command: b.command, cwd: result.cwd || sess.cwd,
              ok: result.ok, code: result.code, duration: result.ms || 0,
              session: b.session, source, tool,
              ...(result.ok ? {} : { error: String(result.stderr || "").slice(0, 1000) }),
            });
            audit({ type: "session", server: sess.serverName, command: b.command, session: b.session, ok: result.ok, code: result.code, ms: result.ms || 0, source, tool });
            r = { ok: true, ...result };
            r.alias = aliasForId(sess.id);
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
          const alias = aliasForId(id);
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
          SESSION_ID_ALIAS.clear();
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
            await Promise.allSettled([...SESSION_POOL.values()].map((s) => s.ensureReady()));
            r = { ok: true, reconnected: SESSION_POOL.size }; break;
          case "disconnect":
            {
              const n = SESSION_POOL.size;
              for (const s of SESSION_POOL.values()) s.close();
              SESSION_POOL.clear();
              SESSION_ALIAS.clear();
              SESSION_ID_ALIAS.clear();
              r = { ok: true, disconnected: n };
            }
            break;
          case "cleanup":
            for (const s of SESSION_POOL.values()) s.close();
            SESSION_POOL.clear();
            SESSION_ALIAS.clear();
            SESSION_ID_ALIAS.clear();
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
      } else if (p === "/api/files" || p === "/api/files/list") {
        const srvName = String(b.server || url.searchParams.get("server") || "");
        const remotePath = String(b.path ?? url.searchParams.get("path") ?? "");
        if (!srvName) return json(res, { ok: false, error: "缺少 server 参数" }, 400);
        try {
          r = await listRemoteFiles(srvName, remotePath, b);
        } catch (err) {
          return json(res, { ok: false, error: err.message || String(err) }, err.statusCode || 500);
        }
      } else if (p === "/api/files/upload" && method === "post") {
        const srvName = String(b.server || "");
        const remoteDir = String(b.remoteDir ?? b.path ?? "");
        const rawFilename = String(b.filename || "");
        const filename = path.posix.basename(rawFilename.replace(/\\/g, "/"));
        const contentBase64 = String(b.contentBase64 ?? b.content ?? "");
        if (!srvName || !filename) return json(res, { ok: false, error: "缺少 server 或 filename 参数" }, 400);
        // basename("..") 仍为 ".."，join(absDir, "..") 会指向父目录，构成路径逃逸隐患；
        // 与 /api/files/mkdir 的 safeChildName 防护保持一致，显式拒绝 . 与 ..
        if (filename === "." || filename === "..") {
          return json(res, { ok: false, error: "文件名无效（不能是 . 或 ..）" }, 400);
        }
        const rawB64 = contentBase64.includes(",") ? contentBase64.split(",").pop() : contentBase64;
        const buf = Buffer.from(rawB64, "base64");
        let ctx;
        try {
          ctx = await getSftpContext(srvName, b);
          const { sftp, session } = ctx;
          const targetDir = await resolveRemotePath(sftp, session, remoteDir);
          const absDir = await sftpRealpath(sftp, targetDir);
          const fullRemotePath = path.posix.join(absDir, filename);
          await new Promise((resolve, reject) => {
            sftp.writeFile(fullRemotePath, buf, (err) => (err ? reject(err) : resolve()));
          });
          audit({ action: "files-upload", server: srvName, remotePath: fullRemotePath, size: buf.length, ok: true });
          r = { ok: true, remotePath: fullRemotePath, size: buf.length };
        } catch (err) {
          return json(res, { ok: false, error: err.message || String(err) }, err.statusCode || 500);
        } finally {
          try { ctx?.sftp?.end(); } catch {}
          try { ctx?.ownedClient?.end(); } catch {}
        }
      } else if (p === "/api/files/mkdir" && method === "post") {
        const srvName = String(b.server || "");
        const parentPath = String(b.path ?? b.remoteDir ?? "");
        const nameCheck = safeChildName(b.name);
        if (!srvName) return json(res, { ok: false, error: "缺少 server 参数" }, 400);
        if (nameCheck.error) return json(res, { ok: false, error: nameCheck.error }, 400);
        let ctx;
        try {
          ctx = await getSftpContext(srvName, b);
          const { sftp, session } = ctx;
          const resolvedParent = await resolveRemotePath(sftp, session, parentPath);
          const absParent = await sftpRealpath(sftp, resolvedParent);
          const targetDir = path.posix.join(absParent, nameCheck.value);
          await new Promise((resolve, reject) => {
            sftp.mkdir(targetDir, (err) => (err ? reject(err) : resolve()));
          });
          audit({ action: "files-mkdir", server: srvName, path: targetDir, ok: true });
          r = { ok: true, path: targetDir };
        } catch (err) {
          return json(res, { ok: false, error: err.message || String(err) }, err.statusCode || 500);
        } finally {
          try { ctx?.sftp?.end(); } catch {}
          try { ctx?.ownedClient?.end(); } catch {}
        }
      } else if (p === "/api/files/delete" && method === "post") {
        const srvName = String(b.server || "");
        const targetPath = String(b.path ?? "");
        if (!srvName || !targetPath) return json(res, { ok: false, error: "缺少 server 或 path 参数" }, 400);
        if (targetPath === "/" || targetPath === "." || targetPath === ".." || targetPath === "~" || targetPath === "$HOME") {
          return json(res, { ok: false, error: "禁止删除根目录、主目录或当前目录本身" }, 400);
        }
        const PROTECTED_DIRS = new Set(["/", "/home", "/root", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/opt", "/boot", "/dev", "/proc", "/sys"]);
        let ctx;
        try {
          ctx = await getSftpContext(srvName, b);
          const { sftp, session } = ctx;
          const homeDir = await sftpRealpathStrict(sftp, ".");
          const resolvedTarget = await resolveDeletionTarget(sftp, session, targetPath);
          if (PROTECTED_DIRS.has(resolvedTarget) || (homeDir && resolvedTarget === homeDir)) {
            return json(res, { ok: false, error: `禁止删除受保护目录: ${resolvedTarget}` }, 400);
          }
          await new Promise((resolve, reject) => {
            sftp.lstat(resolvedTarget, (statErr, stats) => {
              if (statErr) return reject(statErr);
              const isDirTarget = typeof stats.isDirectory === "function" ? stats.isDirectory() : ((stats.mode & 0o170000) === 0o040000);
              if (targetPath.endsWith("/") && !isDirTarget) {
                return reject(Object.assign(new Error("以 / 结尾的删除路径必须是实际目录"), { statusCode: 400 }));
              }
              const fn = isDirTarget ? sftp.rmdir.bind(sftp) : sftp.unlink.bind(sftp);
              fn(resolvedTarget, (delErr) => {
                if (delErr) {
                  if (isDirTarget) return reject(Object.assign(new Error("目录非空或无权删除（当前仅支持删除文件或空目录）"), { statusCode: 400 }));
                  reject(delErr);
                } else resolve();
              });
            });
          });
          audit({ action: "files-delete", server: srvName, path: resolvedTarget, ok: true });
          r = { ok: true, path: resolvedTarget };
        } catch (err) {
          return json(res, { ok: false, error: err.message || String(err) }, err.statusCode || 500);
        } finally {
          try { ctx?.sftp?.end(); } catch {}
          try { ctx?.ownedClient?.end(); } catch {}
        }
      } else if (p === "/api/files/read" || p === "/api/files/download") {
        const srvName = String(b.server || url.searchParams.get("server") || "");
        const targetPath = String(b.path ?? url.searchParams.get("path") ?? "");
        if (!srvName || !targetPath) return json(res, { ok: false, error: "缺少 server 或 path 参数" }, 400);
        const MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024;
        let ctx;
        try {
          ctx = await getSftpContext(srvName, b);
          const { sftp, session } = ctx;
          const resolvedTarget = await resolveRemotePath(sftp, session, targetPath);
          const filename = path.posix.basename(resolvedTarget);
          const dataBuf = await readSftpFileBounded(sftp, resolvedTarget, MAX_DOWNLOAD_BYTES);
          audit({ action: "files-download", server: srvName, path: resolvedTarget, size: dataBuf.length, ok: true });
          r = {
            ok: true,
            filename,
            path: resolvedTarget,
            size: dataBuf.length,
            contentBase64: dataBuf.toString("base64"),
          };
        } catch (err) {
          return json(res, { ok: false, error: err.message || String(err) }, err.statusCode || 500);
        } finally {
          try { ctx?.sftp?.end(); } catch {}
          try { ctx?.ownedClient?.end(); } catch {}
        }
      } else if (p === "/api/sftp/upload" || p === "/api/sftp/download") {
        const isUpload = p === "/api/sftp/upload";
        const srvName = String(b.server || "").trim();
        const localPath = String(b.localPath || "").trim();
        const remotePath = String(b.remotePath || "").trim();
        if (!srvName || !localPath || !remotePath) {
          r = { ok: false, error: "缺少 server、localPath 或 remotePath" };
        } else {
          const srv = ensureServers().find((s) => s.name === srvName);
          if (!srv) r = { ok: false, error: "服务器未找到: " + srvName };
          else {
            const { credential: cred, error: credErr } = connectionCredential(srv, b);
            if (credErr) r = { ok: false, error: credErr };
            else {
              const auth = resolveAuth(srv, cred);
              r = await new Promise((resolve) => {
                const client = new Client();
                let settled = false;
                const finish = (payload) => {
                  if (settled) return;
                  settled = true;
                  clearTimeout(timer);
                  try { client.end(); } catch {}
                  resolve(payload);
                };
                const timer = setTimeout(() => finish({ ok: false, error: "SFTP 传输超时 (60s)" }), 60000);
                if (auth.password) {
                  client.on("keyboard-interactive", (n, i, l, prompts, cb) => cb((prompts || []).map(() => auth.password)));
                }
                client.on("ready", () => {
                  client.sftp((sftpErr, sftp) => {
                    if (sftpErr) return finish({ ok: false, error: friendlySshError(sftpErr) });
                    const fn = isUpload ? sftp.fastPut.bind(sftp) : sftp.fastGet.bind(sftp);
                    const srcPath = isUpload ? localPath : remotePath;
                    const dstPath = isUpload ? remotePath : localPath;
                    fn(srcPath, dstPath, (xferErr) => {
                      try { sftp.end(); } catch {}
                      if (xferErr) return finish({ ok: false, error: friendlySshError(xferErr) });
                      audit({ action: isUpload ? "sftp-upload" : "sftp-download", server: srvName, localPath, remotePath, ok: true });
                      finish({ ok: true, localPath, remotePath });
                    });
                  });
                });
                client.on("error", (err) => finish({ ok: false, error: friendlySshError(err) }));
                try { client.connect(auth); } catch (err) { finish({ ok: false, error: friendlySshError(err) }); }
              });
            }
          }
        }
      } else if (p === "/api/known-hosts/remove") {
        const host = String(b.host || "").trim();
        const portNum = b.port !== undefined && b.port !== "" ? Number(b.port) : null;
        if (!host) r = { ok: false, error: "缺少 host" };
        else {
          loadKnownHosts();
          let removedStore = 0;
          if (portNum) {
            const k = `${host}:${portNum}`;
            if (knownHostsCache[k]) { delete knownHostsCache[k]; removedStore++; }
          } else {
            for (const k of Object.keys(knownHostsCache)) {
              if (k.startsWith(host + ":")) { delete knownHostsCache[k]; removedStore++; }
            }
          }
          if (removedStore > 0) writeJson(KNOWN_HOSTS_FILE, knownHostsCache);
          r = { ok: true, removed: removedStore };
        }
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
// 端口必须是 1-65535 的整数：port.json 内容不可信，非整数会生成非法监听地址，
// 并被写回文件后被 MCP 侧读取，破坏看板地址与注入脚本。
let port = Number(process.env.CODEX_SSH_PORT);
if (!Number.isInteger(port) || port <= 0 || port > 65535) port = 0;
if (!port) {
  try {
    const p = Number(JSON.parse(fs.readFileSync(PORT_FILE, "utf8")).port);
    if (Number.isInteger(p) && p > 0 && p <= 65535) port = p;
  } catch {}
}
if (!port) port = 18762;
fs.writeFileSync(PORT_FILE, JSON.stringify({ port }), "utf8");

server.listen(port, "127.0.0.1", () => {
  console.log(`[codex-ssh] 本地 HTTP API 运行在 http://127.0.0.1:${port}`);
});
server.on("error", (e) => {
  console.error("[codex-ssh] server error:", e.message);
  process.exit(1);
});

process.on("SIGTERM", () => {
  for (const s of SESSION_POOL.values()) s.close();
  server.close(() => process.exit(0));
});
