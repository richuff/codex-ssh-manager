// 模拟 Codex 的 MCP 客户端：按 config.toml 的方式启动 ssh-manager 并测试完整握手
const { spawn } = require("node:child_process");

const proc = spawn("node", ["C:\\Users\\pifeiy\\.codex\\plugins\\ssh-manager\\mcp-server.mjs"], {
  stdio: ["pipe", "pipe", "pipe"],
  // Codex 会以特定 cwd 启动；模拟常见场景
  cwd: process.env.USERPROFILE,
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
  // 解析所有响应
  const lines = stdout.trim().split("\n").filter(Boolean);
  let ok = 0, fail = 0;
  for (const line of lines) {
    try {
      const msg = JSON.parse(line);
      if (msg.id === 1) { console.log("initialize: " + (msg.result ? "OK" : "FAIL")); msg.result ? ok++ : fail++; }
      if (msg.id === 2) {
        const count = msg.result?.tools?.length || 0;
        console.log("tools/list: " + (count > 0 ? `OK (${count} tools)` : "FAIL"));
        count > 0 ? ok++ : fail++;
      }
      if (msg.id === 3) {
        const text = msg.result?.content?.[0]?.text || "";
        const hasServers = text.includes("172.29.27.21") || text.includes("servers");
        console.log("tools/call: " + (hasServers ? "OK" : "FAIL"));
        hasServers ? ok++ : fail++;
      }
    } catch {}
  }
  console.log(`\nSummary: ${ok} passed, ${fail} failed`);
  if (stderr) console.log("STDERR:", stderr);
  proc.kill();
  process.exit(fail > 0 ? 1 : 0);
}, 5000);