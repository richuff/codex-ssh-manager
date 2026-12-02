// 模拟 Codex 的 MCP 客户端：按 .mcp.json 的方式启动 ssh-manager 并测试完整握手
const { spawn } = require("node:child_process");
const path = require("node:path");

const serverScript = path.join(__dirname, "mcp-server.mjs");

const proc = spawn("node", [serverScript], {
  stdio: ["pipe", "pipe", "pipe"],
  // Codex 会以特定 cwd 启动；用插件根目录模拟
  cwd: __dirname,
});

let stdout = "";
let stderr = "";
proc.stdout.on("data", (d) => { stdout += d.toString(); });
proc.stderr.on("data", (d) => { stderr += d.toString(); });
proc.on("error", (e) => {
  console.log("SPAWN ERROR:", e.message);
  process.exit(1);
});
proc.on("exit", (code) => {
  console.log("PROC EXITED:", code);
  if (stderr) console.log("STDERR:", stderr);
  process.exit(0);
});

function send(obj) {
  proc.stdin.write(JSON.stringify(obj) + "\n");
}

const responses = {};
function handleLine(line) {
  try {
    const msg = JSON.parse(line);
    if (msg.id !== undefined) responses[msg.id] = msg;
  } catch {}
}

// MCP 标准握手流程
setTimeout(() => {
  console.log("[1] initialize ...");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "codex", version: "1.0" } } });
}, 200);

setTimeout(() => {
  console.log("[2] notifications/initialized ...");
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
}, 500);

setTimeout(() => {
  console.log("[3] tools/list ...");
  send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
}, 800);

setTimeout(() => {
  console.log("[4] tools/call ssh_list_servers ...");
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ssh_list_servers", arguments: {} } });
}, 1100);

setTimeout(() => {
  console.log("\n=== RESULTS ===");
  let ok = 0, fail = 0;
  const r1 = responses[1];
  if (r1 && r1.result) { console.log("initialize: OK"); ok++; }
  else { console.log("initialize: FAIL"); fail++; }

  const r2 = responses[2];
  const toolCount = r2?.result?.tools?.length || 0;
  if (toolCount > 0) { console.log("tools/list: OK (" + toolCount + " tools)"); ok++; }
  else { console.log("tools/list: FAIL"); fail++; }

  const r3 = responses[3];
  const text = r3?.result?.content?.[0]?.text || "";
  let hasPayload = false;
  try { hasPayload = Array.isArray(JSON.parse(text)); } catch {}
  if (r3 && !r3.error && hasPayload) { console.log("tools/call ssh_list_servers: OK"); ok++; }
  else { console.log("tools/call ssh_list_servers: FAIL", text); fail++; }

  console.log(`\nSummary: ${ok} passed, ${fail} failed`);
  if (stderr) console.log("STDERR:", stderr);
  proc.kill();
  process.exit(fail > 0 ? 1 : 0);
}, 5000);

// 逐行解析响应
let buffer = "";
proc.stdout.on("data", (d) => {
  buffer += d.toString();
  let idx;
  while ((idx = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (line) handleLine(line);
  }
});
