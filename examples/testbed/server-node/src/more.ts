// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
// Second batch: IDOR, prototype pollution, ReDoS, regex injection, stored SSRF,
// mass assignment, NoSQL injection, router-level auth, callbacks.
import express from "express";
import _ from "lodash";
import { exec } from "child_process";
import { MongoClient } from "mongodb";
import { requireAdmin, requireLogin } from "./auth";

const router = express.Router();
const mongo = new MongoClient(process.env.MONGO_URL as string);
const users = mongo.db("shop").collection("users");
const orders = mongo.db("shop").collection("orders");
const webhooks = mongo.db("shop").collection("webhooks");
const settings: any = {};
const config: any = {};

// V31 IDOR: any logged-in user reads any order
router.get("/orders/:id", requireLogin, async (req, res) => {
  const order = await orders.findOne({ _id: String(req.params.id) });
  res.json(order);
});

// S15 safe: the order must belong to the current user
router.get("/my-orders/:id", requireLogin, async (req, res) => {
  const order = await orders.findOne({ _id: String(req.params.id) });
  if (!order || order.userId !== req.session.user.id) {
    return res.status(404).end();
  }
  res.json(order);
});

// V32 prototype pollution: nested assignment with attacker keys
router.post("/settings", (req, res) => {
  settings[req.body.section][req.body.key] = req.body.value;
  res.status(204).end();
});

// S16 safe: dangerous keys rejected
router.post("/settings-safe", (req, res) => {
  const section = String(req.body.section);
  if (section === "__proto__" || section === "constructor" || section === "prototype") {
    return res.status(400).end();
  }
  settings[section][req.body.key] = req.body.value;
  res.status(204).end();
});

// V33 prototype pollution: deep merge of the request body
router.post("/config", (req, res) => {
  _.merge(config, req.body);
  res.status(204).end();
});

// V34 ReDoS: nested quantifiers on user input
router.get("/validate-name", (req, res) => {
  const name = String(req.query.name);
  res.json({ ok: /^(\w+\s?)*$/.test(name) });
});

// S17 safe: same regex, but the input length is limited first
router.get("/validate-name-safe", (req, res) => {
  const name = String(req.query.name);
  if (name.length > 30) {
    return res.status(400).end();
  }
  res.json({ ok: /^(\w+\s?)*$/.test(name) });
});

// V35 regex injection: user input compiled as a regex
router.get("/search-pattern", (req, res) => {
  const re = new RegExp(String(req.query.pattern));
  res.json({ ok: re.test("catalog") });
});

// V36 stored (second-order) SSRF: the server calls a URL saved by a user
router.post("/webhooks/:id/fire", requireLogin, async (req, res) => {
  const hook = await webhooks.findOne({ _id: String(req.params.id), ownerId: req.session.user.id });
  await fetch(hook.targetUrl);
  res.status(202).end();
});

// V37 mass assignment: the whole body becomes the new user
router.post("/register", async (req, res) => {
  await users.insertOne(req.body);
  res.status(201).end();
});

// S18 safe: only the allowed fields
router.post("/register-safe", async (req, res) => {
  await users.insertOne({ email: String(req.body.email), name: String(req.body.name) });
  res.status(201).end();
});

// V38 NoSQL injection: {"password": {"$ne": null}} logs in as anyone
router.post("/login", async (req, res) => {
  const user = await users.findOne({ email: req.body.email, password: req.body.password });
  res.json({ ok: !!user });
});

// S19 safe: values forced to strings
router.post("/login-safe", async (req, res) => {
  const user = await users.findOne({ email: String(req.body.email), password: String(req.body.password) });
  res.json({ ok: !!user });
});

// S20 safe: protected by a router-level middleware
const adminRouter = express.Router();
adminRouter.use(requireAdmin);
adminRouter.delete("/accounts/:id", async (req, res) => {
  await users.deleteOne({ _id: String(req.params.id) });
  res.status(204).end();
});

// V39 missing authorization: the same deletion on an unprotected router
router.delete("/accounts/:id", async (req, res) => {
  await users.deleteOne({ _id: String(req.params.id) });
  res.status(204).end();
});

// V40 command injection inside a callback
router.post("/ping-all", (req, res) => {
  const hosts: string[] = req.body.hosts;
  hosts.forEach((h) => {
    exec("ping -c 1 " + h);
  });
  res.status(202).end();
});

export { router, adminRouter };
