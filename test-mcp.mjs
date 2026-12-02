#!/usr/bin/env node
// 简易 MCP 客户端：启动 mcp-server.mjs 子进程，发送 JSON-RPC 消息并校验响应
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const proc = spawn("node", [path.join(__dirname, "mcp-server.mjs")], {
  stdio: ["pipe", "pipe", "pipe"],
});

const responses = {};
let buffer = "";
proc.stdout.on("data", (d) => {
  buffer += d.toString("utf8");
  let idx;
  while ((idx = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      if (msg.id !== undefined) responses[msg.id] = msg;
      console.log("RESPONSE:", JSON.stringify(msg, null, 2));
    } catch {
      console.log("RAW:", line);
    }
  }
});
proc.stderr.on("data", (d) => console.error("SERVER STDERR:", d.toString("utf8")));

function send(obj) {
  proc.stdin.write(JSON.stringify(obj) + "\n");
}

setTimeout(() => {
  console.log("--- initialize ---");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1" } } });
}, 300);

setTimeout(() => {
  console.log("--- tools/list ---");
  send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
}, 600);

setTimeout(() => {
  console.log("--- tools/call ssh_list_servers ---");
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ssh_list_servers", arguments: {} } });
}, 900);

setTimeout(() => {
  console.log("\n=== ASSERTIONS ===");
  let ok = 0, fail = 0;

  const r1 = responses[1];
  if (r1?.result?.serverInfo?.name === "ssh-manager") { console.log("initialize: OK"); ok++; }
  else { console.log("initialize: FAIL", JSON.stringify(r1)); fail++; }

  const r2 = responses[2];
  const tools = r2?.result?.tools || [];
  if (tools.length >= 13) { console.log("tools/list: OK (" + tools.length + " tools)"); ok++; }
  else { console.log("tools/list: FAIL (" + tools.length + " tools)"); fail++; }

  const r3 = responses[3];
  let listOk = false;
  if (r3 && !r3.error) {
    try { listOk = Array.isArray(JSON.parse(r3.result?.content?.[0]?.text || "null")); } catch {}
  }
  if (listOk) { console.log("tools/call ssh_list_servers: OK"); ok++; }
  else { console.log("tools/call ssh_list_servers: FAIL", JSON.stringify(r3)); fail++; }

  console.log(`\nSummary: ${ok} passed, ${fail} failed`);
  console.log("--- done ---");
  proc.kill();
  process.exit(fail > 0 ? 1 : 0);
}, 2500);
