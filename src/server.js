"use strict";
// Expense Management Platform — employees submit expenses, managers approve or
// reject them. JWT auth with roles; SQLite via node:sqlite; served SPA.
const path = require("path");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { DatabaseSync } = require("node:sqlite");

const db = new DatabaseSync(path.join(__dirname, "..", "expenses.db"));
db.exec("PRAGMA foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'employee',
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
  CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    category TEXT NOT NULL, amount REAL NOT NULL, description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending', spent_on TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
`);
function seed() {
  if (db.prepare("SELECT COUNT(*) c FROM users").get().c) return;
  const mgr = Number(db.prepare("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?, 'manager')")
    .run("Morgan Manager", "manager@demo.test", bcrypt.hashSync("manager1", 10)).lastInsertRowid);
  const emp = Number(db.prepare("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?, 'employee')")
    .run("Evan Employee", "employee@demo.test", bcrypt.hashSync("employee1", 10)).lastInsertRowid);
  const ins = db.prepare("INSERT INTO expenses (user_id,category,amount,description,status,spent_on) VALUES (?,?,?,?,?,?)");
  ins.run(emp, "Travel", 240, "Client visit - flights", "approved", "2026-08-04");
  ins.run(emp, "Meals", 58, "Team lunch", "pending", "2026-08-12");
  ins.run(emp, "Software", 99, "Design tool subscription", "pending", "2026-08-15");
  ins.run(mgr, "Travel", 120, "Conference taxi", "approved", "2026-08-06");
  console.log("Seeded manager@demo.test / manager1 and employee@demo.test / employee1");
}
seed();

const app = express();
app.use(cors()); app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "public")));
const PORT = process.env.PORT || 6001, SECRET = process.env.JWT_SECRET || "dev-expenzo";
const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const sign = (u) => jwt.sign({ sub: u.id, role: u.role }, SECRET, { expiresIn: "7d" });
const pub = (u) => ({ id: u.id, name: u.name, email: u.email, role: u.role });
function auth(req, res, next) {
  const t = (req.headers.authorization || "").replace("Bearer ", "");
  try { const p = jwt.verify(t, SECRET); req.user = db.prepare("SELECT id,name,email,role FROM users WHERE id=?").get(p.sub);
    if (!req.user) throw 0; next(); } catch { res.status(401).json({ error: "Authentication required." }); }
}
const role = (r) => (req, res, next) => req.user.role === r ? next() : res.status(403).json({ error: `Only ${r}s can do that.` });

app.get("/health", (req, res) => res.json({ ok: true }));
app.post("/api/auth/register", asyncH((req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: "All fields required." });
  if (db.prepare("SELECT id FROM users WHERE email=?").get(email.toLowerCase())) return res.status(409).json({ error: "Email taken." });
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(Number(db.prepare("INSERT INTO users (name,email,password_hash) VALUES (?,?,?)").run(name, email.toLowerCase(), bcrypt.hashSync(password, 10)).lastInsertRowid));
  res.status(201).json({ user: pub(u), token: sign(u) });
}));
app.post("/api/auth/login", asyncH((req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE email=?").get(String(req.body?.email || "").toLowerCase());
  if (!u || !bcrypt.compareSync(req.body?.password || "", u.password_hash)) return res.status(401).json({ error: "Invalid credentials." });
  res.json({ user: pub(u), token: sign(u) });
}));
app.get("/api/me", auth, (req, res) => res.json({ user: req.user }));

const withUser = (e) => ({ ...e, user: db.prepare("SELECT name FROM users WHERE id=?").get(e.user_id)?.name });
// Employees see their own; managers see everyone's.
app.get("/api/expenses", auth, asyncH((req, res) => {
  const { status } = req.query;
  const isMgr = req.user.role === "manager";
  const where = [], params = {};
  if (!isMgr) { where.push("user_id = $uid"); params.uid = req.user.id; }
  if (status) { where.push("status = $st"); params.st = status; }
  const w = where.length ? "WHERE " + where.join(" AND ") : "";
  res.json(db.prepare(`SELECT * FROM expenses ${w} ORDER BY created_at DESC`).all(params).map(withUser));
}));
app.post("/api/expenses", auth, asyncH((req, res) => {
  const { category, amount, description = "", spent_on } = req.body || {};
  if (!category || amount == null || Number(amount) <= 0) return res.status(400).json({ error: "category and a positive amount are required." });
  const info = db.prepare("INSERT INTO expenses (user_id,category,amount,description,spent_on) VALUES (?,?,?,?,?)")
    .run(req.user.id, category, Number(amount), description, spent_on || new Date().toISOString().slice(0, 10));
  res.status(201).json(withUser(db.prepare("SELECT * FROM expenses WHERE id=?").get(Number(info.lastInsertRowid))));
}));
app.patch("/api/expenses/:id/status", auth, role("manager"), asyncH((req, res) => {
  const { status } = req.body || {};
  if (!["approved", "rejected", "pending"].includes(status)) return res.status(400).json({ error: "Invalid status." });
  const info = db.prepare("UPDATE expenses SET status=? WHERE id=?").run(status, Number(req.params.id));
  if (!info.changes) return res.status(404).json({ error: "Expense not found." });
  res.json(withUser(db.prepare("SELECT * FROM expenses WHERE id=?").get(Number(req.params.id))));
}));
app.get("/api/summary", auth, asyncH((req, res) => {
  const isMgr = req.user.role === "manager";
  // Scope to the user unless they are a manager. Parameterised for safety.
  const scope = isMgr ? "" : "WHERE user_id = $uid";
  const params = isMgr ? {} : { uid: req.user.id };
  const byStatus = db.prepare(`SELECT status, COUNT(*) n, ROUND(SUM(amount),2) total FROM expenses ${scope} GROUP BY status`).all(params);
  const approvedScope = isMgr ? "WHERE status='approved'" : "WHERE status='approved' AND user_id = $uid";
  const approvedTotal = db.prepare(`SELECT ROUND(COALESCE(SUM(amount),0),2) t FROM expenses ${approvedScope}`).get(params).t;
  res.json({ byStatus, approvedTotal });
}));

app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));
app.use((err, req, res, _n) => { console.error(err); res.status(500).json({ error: "Server error." }); });
app.listen(PORT, () => console.log(`Expense Management Platform on http://localhost:${PORT}`));
