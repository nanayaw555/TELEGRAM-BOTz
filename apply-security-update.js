#!/usr/bin/env node
"use strict";

/*
 * ICEMAN BOOK HUB - defensive security monitoring patch
 * Run this file beside your existing server.js:
 *   node apply-security-update.js
 *
 * It creates server.updated.js and does not overwrite your original server.js.
 * Review server.updated.js, then rename it to server.js when ready.
 */
const fs = require("fs");
const path = require("path");

const sourcePath = path.join(process.cwd(), "server.js");
const outputPath = path.join(process.cwd(), "server.updated.js");
if (!fs.existsSync(sourcePath)) {
  console.error("server.js was not found in the current directory.");
  process.exit(1);
}
let s = fs.readFileSync(sourcePath, "utf8");
const original = s;

function replaceOnce(oldText, newText, label) {
  const first = s.indexOf(oldText);
  if (first < 0 || s.indexOf(oldText, first + oldText.length) >= 0) {
    throw new Error("Could not safely locate a unique code section: " + label);
  }
  s = s.slice(0, first) + newText + s.slice(first + oldText.length);
}
function requireText(value, label) {
  if (!s.includes(value)) throw new Error("Missing expected code section: " + label);
}

/* Remove rate-limit middleware entirely. No IP blocking or rate limiting is added. */
replaceOnce('const rateLimit = require("express-rate-limit");\n', "", "rate-limit import");
replaceOnce(
'const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });\nconst registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });\nconst requestLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });\n',
"",
"rate-limit declarations"
);
s = s.replace('app.post("/api/auth/register", registerLimiter, (req, res, next) => {', 'app.post("/api/auth/register", (req, res, next) => {');
s = s.replace('app.post("/api/auth/login", loginLimiter, (req, res, next) => {', 'app.post("/api/auth/login", (req, res, next) => {');
s = s.replace('app.post("/api/admin/login", loginLimiter, (req, res, next) => {', 'app.post("/api/admin/login", (req, res, next) => {');
s = s.replace('app.post("/api/requests", requestLimiter, (req, res) => {', 'app.post("/api/requests", (req, res) => {');

/* Extend the existing table in-place. Existing databases are preserved. */
replaceOnce(
'CREATE TABLE IF NOT EXISTS security_events (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ip_hash TEXT NOT NULL,\n  event_type TEXT NOT NULL,\n  request_count INTEGER NOT NULL DEFAULT 0,\n  route TEXT,\n  detected_at INTEGER NOT NULL\n);',
'CREATE TABLE IF NOT EXISTS security_events (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ip_hash TEXT NOT NULL,\n  event_type TEXT NOT NULL,\n  request_count INTEGER NOT NULL DEFAULT 0,\n  route TEXT,\n  detected_at INTEGER NOT NULL,\n  source_ip TEXT,\n  method TEXT,\n  user_agent TEXT,\n  status_code INTEGER,\n  details TEXT\n);',
"security event schema"
);
replaceOnce(
'CREATE INDEX IF NOT EXISTS idx_security_detected ON security_events(detected_at);',
'CREATE INDEX IF NOT EXISTS idx_security_detected ON security_events(detected_at);',
"security event index"
);

/* Add migration for databases created before the new columns existed. */
replaceOnce(
'const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(48).toString("hex");',
`// Safe additive migration: never drops or recreates existing user data.
const securityColumns = new Set(
  db.prepare("PRAGMA table_info(security_events)").all().map(column => column.name)
);
for (const [name, type] of [
  ["source_ip", "TEXT"],
  ["method", "TEXT"],
  ["user_agent", "TEXT"],
  ["status_code", "INTEGER"],
  ["details", "TEXT"]
]) {
  if (!securityColumns.has(name)) {
    db.exec(\`ALTER TABLE security_events ADD COLUMN \${name} \${type}\`);
  }
}

const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(48).toString("hex");`,
"additive database migration"
);

/* Replace the old event insert and recorder with richer evidence fields. */
replaceOnce(
`const insertSecurityEvent = db.prepare(\`
INSERT INTO security_events (ip_hash,event_type,request_count,route,detected_at)
VALUES (?,?,?,?,?)
\`);
function recordSecurityEvent(hash, type, count, route) {
  const now = Math.floor(Date.now() / 1000);
  try {
    insertSecurityEvent.run(hash, type, count, String(route || "/").slice(0, 150), now);
    security.totalEvents++;
    security.lastAttackAt = now;
  } catch (err) {
    console.error("Security event recording failed:", err.message);
  }
}`,
`const insertSecurityEvent = db.prepare(\`
INSERT INTO security_events
(ip_hash,event_type,request_count,route,detected_at,source_ip,method,user_agent,status_code,details)
VALUES (?,?,?,?,?,?,?,?,?,?)
\`);
function recordSecurityEvent(req, type, count, details = "") {
  const now = Math.floor(Date.now() / 1000);
  const ip = String(req.ip || req.socket.remoteAddress || "unknown").slice(0, 100);
  const hash = hashAddress(ip);
  try {
    insertSecurityEvent.run(
      hash,
      String(type).slice(0, 80),
      Number(count) || 0,
      String(req.originalUrl || req.path || "/").split("?")[0].slice(0, 200),
      now,
      ip,
      String(req.method || "UNKNOWN").slice(0, 12),
      String(req.get("user-agent") || "unknown").slice(0, 300),
      Number(req.res?.statusCode) || 0,
      String(details || "").slice(0, 300)
    );
    security.totalEvents++;
    security.lastAttackAt = now;
  } catch (err) {
    console.error("Security event recording failed:", err.message);
  }
}`,
"security event recorder"
);

/* Update the spike recorder call and remove stale blocked-request accounting. */
s = s.replace('recordSecurityEvent(hash, "SUSPICIOUS_REQUEST_SPIKE", item.count, req.path);',
              'recordSecurityEvent(req, "SUSPICIOUS_REQUEST_SPIKE", item.count, "High request volume within a 60-second observation window.");');
replaceOnce(
`  res.on("finish", () => {
    if (res.statusCode === 429) {
      security.blockedRequests++;
      if (!item.rateLimitRecorded) {
        item.rateLimitRecorded = true;
        recordSecurityEvent(hash, "RATE_LIMIT_BLOCK", item.count, req.path);
      }
    }
  });
`,
"",
"remove blocked-request event listener"
);
s = s.replace('rateLimitRecorded: false', 'rateLimitRecorded: false'); // harmless compatibility for in-memory objects
s = s.replace('blockedRequests: 0,', 'blockedRequests: 0,'); // API compatibility; always zero because this app does not block
s = s.replace('security.blockedRequests,', '0,');
s = s.replace('blockedRequests: security.blockedRequests,', 'blockedRequests: 0,');

/* Record failed authentication attempts without recording submitted secrets. */
replaceOnce(
'  if (!valid) return res.status(401).json({ error: "Email or password is incorrect." });',
'  if (!valid) {\n    recordSecurityEvent(req, "FAILED_USER_LOGIN", 1, "Invalid account credentials; password was not logged.");\n    return res.status(401).json({ error: "Email or password is incorrect." });\n  }',
"failed user login logging"
);
replaceOnce(
'  if (!correct) return res.status(403).json({ error: "Incorrect PIN." });',
'  if (!correct) {\n    recordSecurityEvent(req, "FAILED_ADMIN_LOGIN", 1, "Incorrect administrator PIN; submitted PIN was not logged.");\n    return res.status(403).json({ error: "Incorrect PIN." });\n  }',
"failed admin login logging"
);

/* Add an admin-only CSV export route, with proper CSV escaping. */
replaceOnce(
'app.get("/api/admin/security", adminOnly, (req, res) => {',
`function csvCell(value) {
  const text = String(value ?? "");
  return '"' + text.replace(/"/g, '""') + '"';
}

app.get("/api/admin/security/export.csv", adminOnly, (req, res) => {
  const rows = db.prepare(\`
    SELECT id,detected_at,event_type,source_ip,ip_hash,method,route,status_code,
           request_count,user_agent,details
    FROM security_events ORDER BY id DESC LIMIT 5000
  \`).all();
  const columns = ["id","detected_at_utc","event_type","source_ip","ip_hash","method","route","status_code","request_count","user_agent","details"];
  const lines = [columns.join(",")];
  for (const row of rows) {
    lines.push([
      row.id,
      new Date(Number(row.detected_at) * 1000).toISOString(),
      row.event_type,
      row.source_ip,
      row.ip_hash,
      row.method,
      row.route,
      row.status_code,
      row.request_count,
      row.user_agent,
      row.details
    ].map(csvCell).join(","));
  }
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", 'attachment; filename="iceman-security-events.csv"');
  res.send("\\uFEFF" + lines.join("\\r\\n"));
});

app.get("/api/admin/security", adminOnly, (req, res) => {`,
"admin CSV export route"
);

/* Include evidence fields in the admin-only JSON endpoint. */
replaceOnce(
'    SELECT id,ip_hash,event_type,request_count,route,detected_at\n    FROM security_events ORDER BY id DESC LIMIT 100',
'    SELECT id,ip_hash,event_type,request_count,route,detected_at,source_ip,method,user_agent,status_code,details\n    FROM security_events ORDER BY id DESC LIMIT 200',
"security API evidence fields"
);

/* Record repeated API 404 probes without blocking requests. */
replaceOnce(
'app.use((req, res) => {\n  if (req.path.startsWith("/api/")) return res.status(404).json({ error: "API endpoint not found." });',
`const missingRouteCounts = new Map();
app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    const hash = hashAddress(req.ip || req.socket.remoteAddress);
    const key = hash + ":" + req.path.slice(0, 180);
    const current = missingRouteCounts.get(key) || { count: 0, started: Date.now() };
    if (Date.now() - current.started > 10 * 60 * 1000) {
      current.count = 0;
      current.started = Date.now();
    }
    current.count++;
    missingRouteCounts.set(key, current);
    if (current.count === 5 || current.count === 10 || current.count === 20) {
      recordSecurityEvent(req, "REPEATED_UNKNOWN_API_ROUTE", current.count,
        "Repeated requests to a non-existent API route; requests were not blocked.");
    }
    if (missingRouteCounts.size > 5000) missingRouteCounts.clear();
    return res.status(404).json({ error: "API endpoint not found." });
  }`,
"repeated unknown API route detection"
);

if (s === original) throw new Error("No changes were applied.");
fs.writeFileSync(outputPath, s, { mode: 0o600 });
console.log("Created " + outputPath);
console.log("Original server.js was left unchanged.");
