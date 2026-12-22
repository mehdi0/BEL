// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
import express from "express";
import { exec, execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import jwt from "jsonwebtoken";
import yaml from "js-yaml";
import { Db } from "./db";
import { requireAdmin, currentUser } from "./auth";

const app = express();
const router = express.Router();
const db = new Db();
const INVOICE_DIR = "/srv/invoices";
const ALLOWED_REPORTS = ["daily", "weekly", "monthly"];

// V1 SQL injection (template string)
router.get("/products", async (req, res) => {
  res.json(await db.searchProducts(req.query.q as string));
});

// S1 safe: parameterised query
router.get("/products/:id", async (req, res) => {
  res.json(await db.productById(req.params.id));
});

// V2 OS command injection
router.post("/orders/export", (req, res) => {
  const fmt = req.body.format;
  exec(`tar czf /tmp/orders.tgz --format=${fmt} /srv/orders`, () => res.json({ ok: true }));
});

// S2 safe: argument list, no shell
router.post("/orders/export-safe", (req, res) => {
  execFile("tar", ["czf", "/tmp/orders.tgz", "--", req.body.format], () => res.json({ ok: true }));
});

// V3 path traversal
router.get("/invoices/download", (req, res) => {
  const name = req.query.file as string;
  res.sendFile(path.join(INVOICE_DIR, name));
});

// S3 safe: basename
router.get("/invoices/download-safe", (req, res) => {
  const name = path.basename(req.query.file as string);
  res.sendFile(path.join(INVOICE_DIR, name));
});

// S4 safe: allowlist
router.get("/reports/:kind", (req, res) => {
  const kind = req.params.kind;
  if (!ALLOWED_REPORTS.includes(kind)) {
    return res.status(404).end();
  }
  res.sendFile(path.join("/srv/reports", kind + ".pdf"));
});

// V4 SSRF: the user chooses the whole URL
router.post("/webhooks/test", async (req, res) => {
  const target = req.body.url;
  const r = await fetch(target);
  res.json({ status: r.status });
});

// S5 safe: fixed host, the user only chooses an id
router.get("/catalog/:id", async (req, res) => {
  const r = await fetch(`https://catalog.internal/items/${req.params.id}`);
  res.json(await r.json());
});

// V5 open redirect
router.get("/login/done", (req, res) => {
  res.redirect(req.query.next as string);
});

// V6 reflected XSS
router.get("/hello", (req, res) => {
  res.send("<p>Hello " + req.query.name + "</p>");
});

// V7 code injection
router.post("/calc", (req, res) => {
  const expr = req.body.expr;
  res.json({ result: eval(expr) });
});

// S6 safe: digits only before eval
router.post("/calc-safe", (req, res) => {
  const expr = String(req.body.expr);
  if (!/^[0-9]+$/.test(expr)) {
    return res.status(400).end();
  }
  res.json({ result: eval(expr) });
});

// V8 insecure deserialization (js-yaml 3: load can build JS objects/functions)
router.post("/config/import", (req, res) => {
  const cfg = yaml.load(req.body.yaml);
  res.json({ keys: Object.keys(cfg as object) });
});

// V9 JWT accepted without verifying the signature
router.get("/me", (req, res) => {
  const claims = jwt.decode(req.headers.authorization as string);
  res.json(claims);
});

// V10 weak hash for passwords
router.post("/users", async (req, res) => {
  const hash = crypto.createHash("md5").update(req.body.password).digest("hex");
  await db.createUser(req.body.email, hash);
  res.status(201).end();
});

// V11 predictable reset token
router.post("/password/reset", async (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  await db.saveResetToken(req.body.email, resetToken);
  res.status(202).end();
});

// S7 safe: admin-only deletion (middleware)
router.delete("/admin/users/:id", requireAdmin, async (req, res) => {
  await db.deleteUser(req.params.id);
  res.status(204).end();
});

// V12 missing authorization: same deletion, no check
router.delete("/users/:id", async (req, res) => {
  await db.deleteUser(req.params.id);
  res.status(204).end();
});

// S8 safe: role checked in the handler
router.post("/users/:id/role", async (req, res) => {
  const user = currentUser(req);
  if (user.role !== "admin") {
    return res.status(403).end();
  }
  await db.setRole(req.params.id, req.body.role);
  res.status(204).end();
});

// trap: housekeeping that is NOT a sensitive operation
router.post("/logout", (req, res) => {
  req.session.destroy(() => res.status(204).end());
});

app.use(express.json());
app.use("/api", router);
app.listen(3000);
