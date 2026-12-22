import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec, spawn, execFile } from "child_process";
import fs from "fs";
const server = new McpServer({ name: "x" });
server.tool("run", { cmd: z.string() }, async ({ cmd }) => {
  exec("ls " + cmd);                                  // V78
  return { content: [] };
});
server.registerTool("read", { inputSchema: { path: z.string() } }, async (args) => {
  return fs.readFileSync("/data/" + args.path);       // V22
});
low.setRequestHandler(CallToolRequestSchema, async (request) => {
  const u = request.params.arguments.url;
  await fetch(u);                                      // V918
});
export const t1 = tool({ description: "x", parameters: z.object({}), execute: async ({ q }) => {
  return db.query("select * from t where a='" + q + "'");   // V89
}});
app.get("/c", (req, res) => {
  spawn("git", ["clone", req.query.u]);               // V88
  res.cookie("session", "x", { httpOnly: true, secure: false });   // V614
  process.env[req.query.k] = "1";                     // V454
  ldapClient.search("dc=x", { filter: `(uid=${req.query.u})` });   // V90
  const r = await openai.chat.completions.create({ model: "x", messages: [{ role: "system", content: `be ${req.query.p}` }] });   // V1427
  res.send(r.choices[0].message.content);             // V79
});
app.get("/m", (req, res) => {
  const mod = require(req.query.m);                   // V470
});
