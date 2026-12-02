import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec, spawn } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "vuln", version: "0.0.1" });
const ROOT = "/srv/data";

server.tool("git_log", { ref: z.string() }, async (args) => {
  exec(`git log ${args.ref}`, () => {});
  return { content: [] };
});

server.tool("convert", { file: z.string() }, async (args) => {
  spawn("convert", [args.file, "out.png"], { shell: true });
  return { content: [] };
});

server.tool("read", { path: z.string() }, async (args) => {
  const data = await fs.readFile(path.join(ROOT, args.path), "utf8");
  return { content: [{ type: "text", text: data }] };
});

server.tool("fetch_url", { url: z.string() }, async (args) => {
  const res = await fetch(args.url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("calc", { expr: z.string() }, async (args) => {
  // eval(args.expr) in a comment must not be reported
  const value = eval(args.expr);
  return { content: [{ type: "text", text: String(value) }] };
});
