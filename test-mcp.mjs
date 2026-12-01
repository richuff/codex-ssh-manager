#!/usr/bin/env node
// 简易 MCP 客户端：启动 mcp-server.mjs 子进程，发送 JSON-RPC 消息并打印响应
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const proc = spawn("node", [path.join(__dirname, "mcp-server.mjs")], {
  stdio: ["pipe", "pipe", "pipe"],
});

let out = "";
proc.stdout.on("data", (d) => {
  out += d.toString("utf8");
  let idx;
  while ((idx = out.indexOf("\n")) >= 0) {
    const line = out.slice(0, idx).trim();
    out = out.slice(idx + 1);
    if (line) {
      try { console.log("RESPONSE:", JSON.stringify(JSON.parse(line), null, 2)); }
      catch { console.log("RAW:", line); }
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
  console.log("--- done ---");
  proc.kill();
  process.exit(0);
}, 2500);
