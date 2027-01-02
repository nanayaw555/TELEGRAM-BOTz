require("dotenv").config();

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const startTelegram = require("./telegram");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ROOT = __dirname;
const DATA = path.resolve(process.env.DATA_DIR || path.join(ROOT, "data"));
const UPLOADS = path.resolve(process.env.UPLOADS_DIR || path.join(ROOT, "uploads"));
const BOOKS = path.join(UPLOADS, "books");
const IMAGES = path.join(UPLOADS, "images");
const PRODUCTION = process.env.NODE_ENV === "production";

for (const dir of [DATA, BOOKS, IMAGES]) fs.mkdirSync(dir, { recursive: true });

if (PRODUCTION) {
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    throw new Error("Set SESSION_SECRET to a random value of at least 32 characters.");
  }
  if (!process.env.ADMIN_PIN) throw new Error("Set ADMIN_PIN.");
}

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.json({ limit: "1mb" }));

const db = new Database(path.join(DATA, "library.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.pragma("busy_timeout = 5000");

db.exec(`
CREATE TABLE IF NOT EXISTS books (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0,
  filename TEXT NOT NULL,
  cover TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  book_id INTEGER NOT NULL,
  buyer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  token TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(book_id) REFERENCES books(id)
);
CREATE TABLE IF NOT EXISTS visitor_sessions (
  visitor_id TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  page_views INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_hash TEXT NOT NULL,
  event_type TEXT NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 0,
  route TEXT,
  detected_at INTEGER NOT NULL,
  method TEXT,
  user_agent TEXT,
  status_code INTEGER,
  details TEXT
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  last_login TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status);
CREATE INDEX IF NOT EXISTS idx_visitors_last_seen ON visitor_sessions(last_seen);
CREATE INDEX IF NOT EXISTS idx_security_detected ON security_events(detected_at);
CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_at);
`);

// Additive migration for databases created by earlier versions.
const securityColumns = new Set(
  db.prepare("PRAGMA table_info(security_events)").all().map(column => column.name)
);
for (const [name, type] of [
  ["method", "TEXT"],
  ["user_agent", "TEXT"],
  ["status_code", "INTEGER"],
  ["details", "TEXT"]
]) {
  if (!securityColumns.has(name)) {
    db.exec(`ALTER TABLE security_events ADD COLUMN ${name} ${type}`);
  }
}

// With the bot and your chat ID configured, admin and security live only in Telegram.
const TELEGRAM_ADMIN = Boolean(process.env.TELEGRAM_BOT_TOKEN &&
  /^\d+$/.test(process.env.TELEGRAM_ADMIN_CHAT_ID || ""));
const siteUrl = String(process.env.SITE_URL || process.env.RENDER_EXTERNAL_URL || "").replace(/\/+$/, "");
const telegram = startTelegram({
  db,
  siteUrl,
  currency: process.env.CURRENCY || "GHS",
  BOOKS,
  IMAGES,
  removeStoredFile,
  getStatus: () => ({
    totalHandled: traffic.totalRequests,
    incoming: formatBytes(traffic.incomingBytes),
    outgoing: formatBytes(traffic.outgoingBytes),
    responseMs: traffic.responseTimes.length
      ? Math.round(traffic.responseTimes.reduce((a, b) => a + b, 0) / traffic.responseTimes.length) : 0,
    memory: formatBytes(process.memoryUsage().heapUsed),
    memoryTotal: formatBytes(process.memoryUsage().heapTotal),
    blocked: security.blockedRequests,
    requestsPerMinute: traffic.requestTimes.filter(t => t >= Date.now() - 60000).length,
    uptime: Math.floor(process.uptime()),
    sources: [...security.sources]
      .filter(([, item]) => Date.now() - item.started <= SECURITY_WINDOW)
      .sort((a, b) => b[1].count - a[1].count)
  })
});

const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(48).toString("hex");

// NOTE: express-session's default MemoryStore is for development only.
// Configure a persistent session store before deploying multiple instances or relying on production sessions.
app.use(session({
  name: "iceman.sid",
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: PRODUCTION,
    maxAge: 4 * 60 * 60 * 1000
  }
}));

const traffic = {
  totalRequests: 0,
  incomingBytes: 0,
  outgoingBytes: 0,
  responseTimes: [],
  requestTimes: []
};

app.use((req, res, next) => {
  const started = Date.now();
  traffic.totalRequests++;
  traffic.incomingBytes += Number(req.get("content-length") || 0);
  traffic.requestTimes.push(started);
  traffic.requestTimes = traffic.requestTimes.filter(t => t >= started - 60000);
  res.on("finish", () => {
    traffic.outgoingBytes += Number(res.getHeader("content-length") || 0);
    traffic.responseTimes.push(Date.now() - started);
    if (traffic.responseTimes.length > 1000) traffic.responseTimes.shift();
  });
  next();
});

const security = {
  sources: new Map(),
  suspiciousRequests: 0,
  blockedRequests: 0,
  totalEvents: 0,
  lastAttackAt: 0
};
const SECURITY_WINDOW = 60000;
const SUSPICIOUS_LIMIT = 90;
const SECURITY_MAX_SOURCES = 5000;
const securitySecret = process.env.SECURITY_HASH_SECRET || sessionSecret;
const hashAddress = ip => crypto.createHmac("sha256", securitySecret)
  .update(String(ip || "unknown")).digest("hex").slice(0, 24);

const insertSecurityEvent = db.prepare(`
INSERT INTO security_events
(ip_hash,event_type,request_count,route,detected_at,method,user_agent,status_code,details)
VALUES (?,?,?,?,?,?,?,?,?)
`);
function recordSecurityEvent(req, type, count, details = "") {
  const now = Math.floor(Date.now() / 1000);
  const ipHash = hashAddress(req.ip || req.socket.remoteAddress);
  try {
    insertSecurityEvent.run(
      ipHash,
      String(type).slice(0, 80),
      Number(count) || 0,
      String(req.originalUrl || req.path || "/").split("?")[0].slice(0, 200),
      now,
      String(req.method || "UNKNOWN").slice(0, 12),
      String(req.get("user-agent") || "unknown").slice(0, 300),
      Number(req.res?.statusCode) || 0,
      String(details || "").slice(0, 300)
    );
    security.totalEvents++;
    security.lastAttackAt = now;
    telegram.alert(type, `⚠️ ICEMAN security alert\n${type}\nCount: ${count}\nPage: ${String(req.originalUrl || "/").split("?")[0].slice(0, 100)}\nSource: ${ipHash}`);
  } catch (err) {
    console.error("Security event recording failed:", err.message);
  }
}

// Monitoring only: this middleware records suspicious patterns but does not block requests.
app.use((req, res, next) => {
  const now = Date.now();
  const hash = hashAddress(req.ip || req.socket.remoteAddress);
  let item = security.sources.get(hash);
  if (!item) {
    if (security.sources.size >= SECURITY_MAX_SOURCES) {
      security.sources.delete(security.sources.keys().next().value);
    }
    item = { started: now, count: 0, flagged: false };
    security.sources.set(hash, item);
  }
  if (now - item.started > SECURITY_WINDOW) {
    Object.assign(item, { started: now, count: 0, flagged: false });
  }
  item.count++;
  if (item.count > SUSPICIOUS_LIMIT && !item.flagged) {
    item.flagged = true;
    security.suspiciousRequests++;
    recordSecurityEvent(req, "SUSPICIOUS_REQUEST_SPIKE", item.count,
      "High request volume within a 60-second observation window. Request was not blocked.");
  }
  next();
});

// Temporary block after repeated wrong PINs or passwords: 5 failures per 15 minutes.
const loginFailures = new Map();
const LOGIN_WINDOW = 15 * 60 * 1000;
function loginGuard(req, res, next) {
  const key = req.path + ":" + hashAddress(req.ip || req.socket.remoteAddress);
  const now = Date.now();
  let item = loginFailures.get(key);
  if (!item || now - item.started > LOGIN_WINDOW) item = { started: now, count: 0 };
  if (item.count >= 5) {
    security.blockedRequests++;
    return res.status(429).json({ error: "Too many failed attempts. Try again in 15 minutes." });
  }
  // Count the attempt now; forget it if the login succeeds.
  item.count++;
  if (loginFailures.size >= SECURITY_MAX_SOURCES) loginFailures.delete(loginFailures.keys().next().value);
  loginFailures.set(key, item);
  res.on("finish", () => { if (res.statusCode < 400) loginFailures.delete(key); });
  next();
}

// Visitor activity is anonymous unless the visitor creates an account.
const ONLINE_WINDOW = 90;
const addPageView = db.prepare(`
INSERT INTO visitor_sessions(visitor_id,first_seen,last_seen,page_views)
VALUES(?,?,?,1)
ON CONFLICT(visitor_id) DO UPDATE SET
last_seen=excluded.last_seen,
page_views=visitor_sessions.page_views+1
`);
const touchVisitor = db.prepare("UPDATE visitor_sessions SET last_seen=? WHERE visitor_id=?");

app.use((req, res, next) => {
  if (req.path.startsWith("/api/admin") || req.path === "/api/visitor/heartbeat") return next();
  const now = Math.floor(Date.now() / 1000);
  const visitorId = req.session.visitorId ||
    (req.session.visitorId = crypto.randomBytes(16).toString("hex"));
  const pageView = req.method === "GET" &&
    !req.path.startsWith("/api/") &&
    !req.path.startsWith("/uploads/") &&
    !req.path.startsWith("/download/") &&
    req.accepts("html");
  try {
    if (pageView) addPageView.run(visitorId, now, now);
    else touchVisitor.run(now, visitorId);
  } catch (err) {
    console.error("Visitor tracking error:", err.message);
  }
  next();
});

app.post("/api/visitor/heartbeat", (req, res) => {
  const visitorId = req.session.visitorId;
  if (!visitorId) return res.status(401).json({ error: "Visitor session unavailable. Reload the website." });
  const now = Math.floor(Date.now() / 1000);
  try {
    db.prepare(`
      INSERT INTO visitor_sessions(visitor_id,first_seen,last_seen,page_views)
      VALUES(?,?,?,0)
      ON CONFLICT(visitor_id) DO UPDATE SET last_seen=excluded.last_seen
    `).run(visitorId, now, now);
    res.json({ ok: true, online: true });
  } catch (err) {
    console.error("Visitor heartbeat error:", err.message);
    res.status(500).json({ error: "Could not update visitor activity." });
  }
});

if (TELEGRAM_ADMIN) {
  app.use((req, res, next) => {
    let target = req.path;
    try { target = decodeURIComponent(target); } catch {}
    target = path.posix.normalize(target).toLowerCase();
    if (!/^\/(admin|security|api\/admin)/.test(target)) return next();
    recordSecurityEvent(req, "ADMIN_PAGE_PROBE", 1, "Someone tried to open the removed web admin.");
    res.status(404).send("Page not found.");
  });
}

app.use(express.static(path.join(ROOT, "public")));
app.use("/uploads/images", express.static(IMAGES, { fallthrough: false }));

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, file.fieldname === "cover" ? IMAGES : BOOKS),
    filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString("hex") + path.extname(file.originalname).toLowerCase())
  }),
  limits: { fileSize: 25 * 1024 * 1024, files: 2 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (file.fieldname === "book") {
      if (ext !== ".pdf" || file.mimetype !== "application/pdf") return cb(new Error("Only PDF notebooks are allowed."));
    } else if (file.fieldname === "cover") {
      const allowed = { ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp" };
      if (allowed[ext] !== file.mimetype) return cb(new Error("Cover must be JPG, PNG or WEBP."));
    } else return cb(new Error("Unexpected upload field."));
    cb(null, true);
  }
});

const adminOnly = (req, res, next) => req.session.admin
  ? next()
  : res.status(401).json({ error: "Admin login required." });

const userOnly = (req, res, next) => req.session.userId
  ? next()
  : res.status(401).json({ error: "Please log in to continue." });

function validId(value) {
  return /^\d+$/.test(String(value)) && Number(value) > 0 && Number.isSafeInteger(Number(value));
}
function removeStoredFile(dir, filename) {
  if (!filename || path.basename(filename) !== filename) return;
  const target = path.join(dir, filename);
  if (fs.existsSync(target)) fs.unlinkSync(target);
}
function safeDownloadName(title) {
  const clean = String(title || "notebook").replace(/[<>:"/\\|?*\x00-\x1f]/g, "_").trim().slice(0, 120);
  return `${clean || "notebook"}.pdf`;
}
function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let size = value / 1024, index = 0;
  while (size >= 1024 && index < units.length - 1) { size /= 1024; index++; }
  return `${size.toFixed(2)} ${units[index]}`;
}
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(password, salt, 64);
  return `${salt}:${derived.toString("hex")}`;
}
function verifyPassword(password, stored) {
  const [salt, hex] = String(stored || "").split(":");
  if (!salt || !/^[a-f0-9]{128}$/i.test(hex || "")) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hex, "hex");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
function publicUser(row) {
  return { id: row.id, name: row.name, email: row.email, createdAt: row.created_at, lastLogin: row.last_login };
}
function regenerateSession(req, values, callback) {
  req.session.regenerate(err => {
    if (err) return callback(err);
    Object.assign(req.session, values);
    req.session.save(callback);
  });
}

// Public configuration and catalogue.
app.get("/api/config", (req, res) => res.json({
  webAdmin: !TELEGRAM_ADMIN,
  currency: process.env.CURRENCY || "GHS",
  whatsapp: process.env.WHATSAPP_NUMBER || ""
}));
app.get("/api/books", (req, res) => {
  res.json(db.prepare("SELECT id,title,description,price,cover,created_at FROM books ORDER BY id DESC").all());
});

// Visitor accounts.
app.post("/api/auth/register", (req, res, next) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Name must be 2–100 characters." });
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Enter a valid email address." });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error: "Password must be 10–128 characters." });
  try {
    const info = db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name, email, hashPassword(password));
    const row = db.prepare("SELECT id,name,email,created_at,last_login FROM users WHERE id=?").get(info.lastInsertRowid);
    regenerateSession(req, { userId: row.id }, err => {
      if (err) return next(err);
      res.status(201).json({ ok: true, user: publicUser(row) });
    });
  } catch (err) {
    if (String(err.code).startsWith("SQLITE_CONSTRAINT_UNIQUE")) return res.status(409).json({ error: "An account with that email already exists." });
    next(err);
  }
});

app.post("/api/auth/login", loginGuard, (req, res, next) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (email.length > 254 || password.length < 1 || password.length > 128) return res.status(400).json({ error: "Enter your email and password." });
  const row = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  const valid = row ? verifyPassword(password, row.password_hash) : false;
  if (!valid) {
    recordSecurityEvent(req, "FAILED_USER_LOGIN", 1, "Invalid account credentials; submitted password was not logged.");
    return res.status(401).json({ error: "Email or password is incorrect." });
  }
  db.prepare("UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?").run(row.id);
  const safe = db.prepare("SELECT id,name,email,created_at,last_login FROM users WHERE id=?").get(row.id);
  regenerateSession(req, { userId: row.id }, err => {
    if (err) return next(err);
    res.json({ ok: true, user: publicUser(safe) });
  });
});

app.get("/api/auth/me", userOnly, (req, res) => {
  const row = db.prepare("SELECT id,name,email,created_at,last_login FROM users WHERE id=?").get(req.session.userId);
  if (!row) return res.status(401).json({ error: "Account not found. Please log in again." });
  res.setHeader("Cache-Control", "no-store");
  res.json({ user: publicUser(row) });
});

app.post("/api/auth/logout", userOnly, (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Logout failed." });
    res.clearCookie("iceman.sid", { httpOnly: true, sameSite: "lax", secure: PRODUCTION });
    res.json({ ok: true });
  });
});

// Admin login and session.
app.post("/api/admin/login", loginGuard, (req, res, next) => {
  const pin = String(req.body.pin || "");
  const configured = String(process.env.ADMIN_PIN || "");
  const a = Buffer.from(pin), b = Buffer.from(configured);
  const correct = a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!correct) {
    recordSecurityEvent(req, "FAILED_ADMIN_LOGIN", 1, "Incorrect administrator PIN; submitted PIN was not logged.");
    return res.status(403).json({ error: "Incorrect PIN." });
  }
  regenerateSession(req, { admin: true }, err => {
    if (err) return next(err);
    res.json({ ok: true });
  });
});
app.get("/api/admin/session", (req, res) => res.json({ loggedIn: !!req.session.admin }));
app.post("/api/admin/logout", adminOnly, (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Logout failed." });
    res.clearCookie("iceman.sid", { httpOnly: true, sameSite: "lax", secure: PRODUCTION });
    res.json({ ok: true });
  });
});

// Admin user management.
app.get("/api/admin/users", adminOnly, (req, res) => {
  const users = db.prepare("SELECT id,name,email,created_at,last_login FROM users ORDER BY id DESC LIMIT 1000").all();
  res.setHeader("Cache-Control", "no-store");
  res.json(users.map(publicUser));
});
app.delete("/api/admin/users/:id", adminOnly, (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: "Invalid user ID." });
  const result = db.prepare("DELETE FROM users WHERE id=?").run(req.params.id);
  if (!result.changes) return res.status(404).json({ error: "User not found." });
  res.json({ ok: true });
});

// Admin book management.
app.get("/api/admin/books", adminOnly, (req, res) => res.json(db.prepare("SELECT * FROM books ORDER BY id DESC").all()));

app.post("/api/admin/books", adminOnly, upload.fields([{ name: "book", maxCount: 1 }, { name: "cover", maxCount: 1 }]), (req, res, next) => {
  const title = String(req.body.title || "").trim();
  const description = String(req.body.description || "").trim();
  const price = Number(req.body.price || 0);
  const bookFile = req.files?.book?.[0], coverFile = req.files?.cover?.[0];
  if (!title || title.length > 200 || !description || description.length > 10000 || !bookFile) {
    if (bookFile) removeStoredFile(BOOKS, bookFile.filename);
    if (coverFile) removeStoredFile(IMAGES, coverFile.filename);
    return res.status(400).json({ error: "Enter a valid title, description and PDF notebook." });
  }
  if (!Number.isFinite(price) || price < 0) {
    removeStoredFile(BOOKS, bookFile.filename);
    if (coverFile) removeStoredFile(IMAGES, coverFile.filename);
    return res.status(400).json({ error: "Enter a valid price." });
  }
  try {
    const result = db.prepare("INSERT INTO books(title,description,price,filename,cover) VALUES(?,?,?,?,?)")
      .run(title, description, price, bookFile.filename, coverFile?.filename || null);
    res.json({ ok: true, id: result.lastInsertRowid, message: "Notebook published successfully." });
  } catch (err) {
    removeStoredFile(BOOKS, bookFile.filename);
    if (coverFile) removeStoredFile(IMAGES, coverFile.filename);
    next(err);
  }
});

app.put("/api/admin/books/:id", adminOnly, (req, res, next) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: "Invalid book ID." });
  next();
}, upload.fields([{ name: "book", maxCount: 1 }, { name: "cover", maxCount: 1 }]), (req, res, next) => {
  const book = db.prepare("SELECT * FROM books WHERE id=?").get(req.params.id);
  const newBook = req.files?.book?.[0], newCover = req.files?.cover?.[0];
  if (!book) {
    if (newBook) removeStoredFile(BOOKS, newBook.filename);
    if (newCover) removeStoredFile(IMAGES, newCover.filename);
    return res.status(404).json({ error: "Book not found." });
  }
  const title = String(req.body.title ?? book.title).trim();
  const description = String(req.body.description ?? book.description).trim();
  const price = Number(req.body.price ?? book.price);
  if (!title || title.length > 200 || !description || description.length > 10000 || !Number.isFinite(price) || price < 0) {
    if (newBook) removeStoredFile(BOOKS, newBook.filename);
    if (newCover) removeStoredFile(IMAGES, newCover.filename);
    return res.status(400).json({ error: "Enter a valid title, description and price." });
  }
  const filename = newBook?.filename || book.filename;
  const cover = newCover?.filename || book.cover;
  try {
    db.prepare("UPDATE books SET title=?,description=?,price=?,filename=?,cover=? WHERE id=?")
      .run(title, description, price, filename, cover, book.id);
  } catch (err) {
    if (newBook) removeStoredFile(BOOKS, newBook.filename);
    if (newCover) removeStoredFile(IMAGES, newCover.filename);
    return next(err);
  }
  if (newBook) removeStoredFile(BOOKS, book.filename);
  if (newCover && book.cover) removeStoredFile(IMAGES, book.cover);
  res.json({ ok: true });
});

app.delete("/api/admin/books/:id", adminOnly, (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: "Invalid book ID." });
  const book = db.prepare("SELECT * FROM books WHERE id=?").get(req.params.id);
  if (!book) return res.status(404).json({ error: "Book not found." });
  db.transaction(() => {
    db.prepare("DELETE FROM requests WHERE book_id=?").run(book.id);
    db.prepare("DELETE FROM books WHERE id=?").run(book.id);
  })();
  removeStoredFile(BOOKS, book.filename);
  removeStoredFile(IMAGES, book.cover);
  res.json({ ok: true });
});

// Customer purchase requests.
app.post("/api/requests", (req, res) => {
  const bookId = Number(req.body.bookId);
  if (!validId(bookId)) return res.status(400).json({ error: "Invalid book." });
  const book = db.prepare("SELECT * FROM books WHERE id=?").get(bookId);
  if (!book) return res.status(404).json({ error: "Book not found." });
  if (book.price <= 0) return res.status(400).json({ error: "This notebook is free. Download it directly." });
  const name = String(req.body.name || "").trim();
  const phone = String(req.body.phone || "").replace(/[^\d+]/g, "");
  if (name.length < 2 || name.length > 100 || phone.replace(/\D/g, "").length < 9) {
    return res.status(400).json({ error: "Enter your name and a valid WhatsApp number." });
  }
  const result = db.prepare("INSERT INTO requests(book_id,buyer_name,phone) VALUES(?,?,?)").run(book.id, name, phone);
  telegram.alert("REQUEST", `🛒 New book request #${result.lastInsertRowid}: ${book.title}\nOpen the admin page to review it.`);
  res.json({ ok: true, requestId: result.lastInsertRowid, message: "Request sent. The admin will review your payment." });
});

app.get("/api/admin/requests", adminOnly, (req, res) => {
  res.json(db.prepare(`
    SELECT requests.*,books.title AS book_title,books.price
    FROM requests JOIN books ON books.id=requests.book_id
    ORDER BY requests.id DESC
  `).all());
});

app.post("/api/admin/requests/:id/approve", adminOnly, (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: "Invalid request ID." });
  const item = db.prepare(`
    SELECT requests.*,books.filename,books.title
    FROM requests JOIN books ON books.id=requests.book_id WHERE requests.id=?
  `).get(req.params.id);
  if (!item) return res.status(404).json({ error: "Request not found." });
  if (item.status !== "pending") return res.status(400).json({ error: "This request has already been processed." });
  const token = crypto.randomBytes(32).toString("hex");
  const update = db.prepare("UPDATE requests SET status='approved',token=? WHERE id=? AND status='pending'").run(token, item.id);
  if (!update.changes) return res.status(409).json({ error: "This request has already been processed." });
  const link = `${req.protocol}://${req.get("host")}/download/${token}`;
  const digits = item.phone.replace(/\D/g, "");
  const whatsappUrl = `https://wa.me/${digits}?text=` + encodeURIComponent(`Your payment has been approved for ${item.title}. Download your notebook here: ${link}`);
  res.json({ ok: true, downloadUrl: link, whatsappUrl });
});

app.post("/api/admin/requests/:id/reject", adminOnly, (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: "Invalid request ID." });
  const result = db.prepare("UPDATE requests SET status='rejected',token=NULL WHERE id=? AND status='pending'").run(req.params.id);
  if (!result.changes) return res.status(404).json({ error: "Pending request not found." });
  res.json({ ok: true });
});

// Paid and free downloads.
app.get("/download/:token", (req, res) => {
  if (!/^[a-f0-9]{64}$/i.test(String(req.params.token))) return res.status(404).send("This download link is invalid or unavailable.");
  const item = db.prepare(`
    SELECT requests.status,books.filename,books.title
    FROM requests JOIN books ON books.id=requests.book_id WHERE requests.token=?
  `).get(req.params.token);
  if (!item || item.status !== "approved") return res.status(404).send("This download link is invalid or unavailable.");
  const file = path.join(BOOKS, path.basename(item.filename));
  if (!fs.existsSync(file)) return res.status(404).send("Notebook file is unavailable.");
  res.download(file, safeDownloadName(item.title));
});

app.get("/download/free/:id", (req, res) => {
  if (!validId(req.params.id)) return res.status(400).send("Invalid notebook ID.");
  const book = db.prepare("SELECT * FROM books WHERE id=? AND price=0").get(req.params.id);
  if (!book) return res.status(404).send("Free notebook not found.");
  const file = path.join(BOOKS, path.basename(book.filename));
  if (!fs.existsSync(file)) return res.status(404).send("Notebook file is unavailable.");
  res.download(file, safeDownloadName(book.title));
});

// Admin dashboard statistics.
app.get("/api/admin/dashboard", adminOnly, (req, res) => {
  const now = Math.floor(Date.now() / 1000);
  const visitors = db.prepare(`
    SELECT COUNT(*) AS totalVisitors,
      COALESCE(SUM(page_views),0) AS totalPageViews,
      SUM(CASE WHEN last_seen>=? THEN 1 ELSE 0 END) AS onlineVisitors,
      SUM(CASE WHEN date(first_seen,'unixepoch')=date('now') THEN 1 ELSE 0 END) AS todayVisitors,
      SUM(CASE WHEN strftime('%Y-%m',first_seen,'unixepoch')=strftime('%Y-%m','now') THEN 1 ELSE 0 END) AS monthVisitors
    FROM visitor_sessions
  `).get(now - ONLINE_WINDOW);
  const requests = db.prepare(`
    SELECT COUNT(*) AS total,
      SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
      SUM(CASE WHEN status='approved' THEN 1 ELSE 0 END) AS approved,
      SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END) AS rejected
    FROM requests
  `).get();
  const average = traffic.responseTimes.length
    ? Math.round(traffic.responseTimes.reduce((a,b) => a+b, 0) / traffic.responseTimes.length) : 0;
  const uptime = Math.floor(process.uptime());
  const memory = process.memoryUsage();
  const eventStats = db.prepare(`
    SELECT COUNT(*) AS total,
      COALESCE(SUM(CASE WHEN event_type='SUSPICIOUS_REQUEST_SPIKE' THEN 1 ELSE 0 END),0) AS suspicious,
      COALESCE(MAX(detected_at),0) AS lastEvent
    FROM security_events
  `).get();
  res.setHeader("Cache-Control", "no-store");
  res.json({
    onlineVisitors: Number(visitors.onlineVisitors || 0),
    offlineVisitors: Math.max(0, Number(visitors.totalVisitors || 0) - Number(visitors.onlineVisitors || 0)),
    totalVisitors: Number(visitors.totalVisitors || 0),
    todayVisitors: Number(visitors.todayVisitors || 0),
    monthlyVisitors: Number(visitors.monthVisitors || 0),
    pageViews: Number(visitors.totalPageViews || 0),
    totalBooks: Number(db.prepare("SELECT COUNT(*) AS n FROM books").get().n),
    totalRequests: Number(requests.total || 0),
    pendingRequests: Number(requests.pending || 0),
    approvedRequests: Number(requests.approved || 0),
    rejectedRequests: Number(requests.rejected || 0),
    registeredUsersAvailable: true,
    registeredUsers: Number(db.prepare("SELECT COUNT(*) AS n FROM users").get().n),
    uptime: `${Math.floor(uptime/86400)}d ${Math.floor((uptime%86400)/3600)}h ${Math.floor((uptime%3600)/60)}m ${uptime%60}s`,
    requestRate: traffic.requestTimes.filter(t => t >= Date.now() - 60000).length,
    totalRequestsHandled: traffic.totalRequests,
    incomingBytes: traffic.incomingBytes,
    outgoingBytes: traffic.outgoingBytes,
    averageResponseTime: `${average} ms`,
    databaseStatus: db.prepare("SELECT 1 AS ok").get().ok ? "Connected" : "Unavailable",
    serverStatus: "Online",
    memoryUsage: { heapUsed: memory.heapUsed, heapTotal: memory.heapTotal, rss: memory.rss },
    totalMemory: memory.heapTotal,
    suspiciousRequests: Number(eventStats.suspicious || 0),
    blockedRequests: security.blockedRequests,
    securityEvents: Number(eventStats.total || 0),
    trackedSources: security.sources.size,
    lastAttackAt: Number(eventStats.lastEvent || 0)
  });
});

function csvCell(value) {
  let text = String(value ?? "");
  // Prevent spreadsheet formula execution in exported text fields.
  if (/^[\s]*[=+\-@]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
}

app.get("/api/admin/security/export.csv", adminOnly, (req, res) => {
  const rows = db.prepare(`
    SELECT id,detected_at,event_type,ip_hash,method,route,status_code,
           request_count,user_agent,details
    FROM security_events ORDER BY id DESC LIMIT 5000
  `).all();
  const columns = ["id","detected_at_utc","event_type","ip_hash","method","route","status_code","request_count","user_agent","details"];
  const lines = [columns.join(",")];
  for (const row of rows) {
    lines.push([
      row.id,
      new Date(Number(row.detected_at) * 1000).toISOString(),
      row.event_type,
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
  res.send("\uFEFF" + lines.join("\r\n"));
});

app.get("/api/admin/security", adminOnly, (req, res) => {
  const events = db.prepare(`
    SELECT id,ip_hash,event_type,request_count,route,detected_at,method,user_agent,status_code,details
    FROM security_events ORDER BY id DESC LIMIT 200
  `).all();
  const now = Date.now();
  const activeSources = [];
  for (const [identifier, item] of security.sources) {
    if (now - item.started <= SECURITY_WINDOW) {
      activeSources.push({ identifier, requests: item.count, suspicious: item.flagged });
    }
  }
  const stats = db.prepare(`
    SELECT COUNT(*) AS total,
      COALESCE(SUM(CASE WHEN event_type='SUSPICIOUS_REQUEST_SPIKE' THEN 1 ELSE 0 END),0) AS suspicious,
      COALESCE(MAX(detected_at),0) AS lastEvent
    FROM security_events
  `).get();
  res.setHeader("Cache-Control", "no-store");
  res.json({
    suspiciousRequests: Number(stats.suspicious || 0),
    blockedRequests: security.blockedRequests,
    totalEvents: Number(stats.total || 0),
    trackedSources: activeSources.length,
    lastAttackAt: Number(stats.lastEvent || 0),
    events,
    activeSources
  });
});

// Repeated unknown API paths are recorded for review, but remain unblocked.
const missingRouteCounts = new Map();
app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    const hash = hashAddress(req.ip || req.socket.remoteAddress);
    const key = hash + ":" + req.path.slice(0, 180);
    const now = Date.now();
    let current = missingRouteCounts.get(key);
    if (!current || now - current.started > 10 * 60 * 1000) {
      current = { count: 0, started: now, logged: new Set() };
      missingRouteCounts.set(key, current);
    }
    current.count++;
    if ([5, 10, 20].includes(current.count) && !current.logged.has(current.count)) {
      current.logged.add(current.count);
      recordSecurityEvent(req, "REPEATED_UNKNOWN_API_ROUTE", current.count,
        "Repeated requests to a non-existent API route; requests were not blocked.");
    }
    if (missingRouteCounts.size > 5000) missingRouteCounts.clear();
    return res.status(404).json({ error: "API endpoint not found." });
  }
  res.status(404).send("Page not found.");
});

app.use((err, req, res, next) => {
  console.error("Server error:", err);
  if (res.headersSent) return next(err);
  const uploadError = err instanceof multer.MulterError ||
    /Only PDF|Cover must|Unexpected upload/.test(err.message || "");
  res.status(uploadError ? 400 : 500).json({
    error: uploadError ? err.message : "A server error occurred. Please try again."
  });
});

const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [hash, item] of security.sources) {
    if (now - item.started > SECURITY_WINDOW * 2) security.sources.delete(hash);
  }
  for (const [key, item] of missingRouteCounts) {
    if (now - item.started > 10 * 60 * 1000) missingRouteCounts.delete(key);
  }
  try {
    db.prepare(`
      DELETE FROM security_events
      WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 5000)
    `).run();
  } catch (err) {
    console.error("Security cleanup failed:", err.message);
  }
}, 5 * 60 * 1000);
cleanup.unref();

const server = app.listen(PORT, () => {
  console.log(`ICEMAN BOOK HUB running on port ${PORT}`);
  console.log(`Database directory: ${DATA}`);
  console.log(`Book storage directory: ${BOOKS}`);
  console.log(`Image storage directory: ${IMAGES}`);
  console.log("Visitor accounts and defensive security monitoring: enabled");
});

function shutdown() {
  server.close(() => {
    try { db.close(); } catch (_) {}
    process.exit(0);
  });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
