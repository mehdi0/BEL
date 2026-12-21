// Only for testing BEL: do not use this code in production.
// Small Express API over several files with intentional vulnerabilities.
import express, { Request, Response } from "express";
import { exec } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { UserStore } from "./store";
import { authorise, isAdmin } from "./auth";

const app = express();
const store = new UserStore();
const router = express.Router();

router.get("/users/search", async (req: Request, res: Response) => {
  const name = req.query.name as string;
  const rows = await store.searchByName(name);
  res.json(rows);
});

router.get("/users/:id", async (req, res) => {
  const { id } = req.params;
  if (!/^[0-9]+$/.test(id)) {
    return res.status(400).json({ error: "bad id" });
  }
  res.json(await store.byId(id));
});

router.post("/tools/ping", (req, res) => {
  const host = req.body.host;
  exec(`ping -c 1 ${host}`, (err, out) => res.send(out));
});

router.get("/files", (req, res) => {
  const file = req.query.file as string;
  res.sendFile(path.join("/srv/files", file));
});

router.get("/files/safe", (req, res) => {
  const file = path.basename(req.query.file as string);
  res.sendFile(path.join("/srv/files", file));
});

router.get("/preview", async (req, res) => {
  const target = String(req.query.url);
  const r = await fetch(target);
  res.send(await r.text());
});

router.get("/go", (req, res) => {
  res.redirect(req.query.next as string);
});

router.delete("/admin/users/:id", authorise("admin"), async (req, res) => {
  await store.deleteUser(req.params.id);
  res.json({ ok: true });
});

router.delete("/users/:id", async (req, res) => {
  await store.deleteUser(req.params.id);
  res.json({ ok: true });
});

router.post("/users/:id/role", async (req, res) => {
  if (!isAdmin(req)) {
    return res.status(403).json({ error: "forbidden" });
  }
  await store.setRole(req.params.id, req.body.role);
  res.json({ ok: true });
});

router.get("/hello", (req, res) => {
  const who = req.query.who;
  res.send("<h1>Hello " + who + "</h1>");
});

app.use("/api", router);
app.listen(3000);
