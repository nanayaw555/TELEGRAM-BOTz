
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ROOT = __dirname;

// STORAGE DIRECTORIES
const DATA = path.resolve(
  process.env.DATA_DIR || path.join(ROOT, "data")
);

const UPLOADS = path.resolve(
  process.env.UPLOADS_DIR || path.join(ROOT, "uploads")
);

const BOOKS = path.join(UPLOADS, "books");
const IMAGES = path.join(UPLOADS, "images");

for (const directory of [DATA, BOOKS, IMAGES]) {
  fs.mkdirSync(directory, { recursive: true });
}

// PRODUCTION SECURITY CHECKS
if (process.env.NODE_ENV === "production") {
  if (!process.env.SESSION_SECRET || !process.env.ADMIN_PIN) {
    throw new Error(
      "SESSION_SECRET and ADMIN_PIN must be configured."
    );
  }

  if (process.env.SESSION_SECRET.length < 32) {
    throw new Error(
      "SESSION_SECRET must contain at least 32 characters."
    );
  }

  if (
    DATA.startsWith(ROOT + path.sep) ||
    UPLOADS.startsWith(ROOT + path.sep)
  ) {
    console.warn(
      "WARNING: DATA_DIR or UPLOADS_DIR is inside the application directory. " +
      "Configure Render persistent disk paths to protect uploaded books and database data."
    );
  }
}

// DATABASE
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
  detected_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_requests_status
ON requests(status);

CREATE INDEX IF NOT EXISTS idx_visitors_last_seen
ON visitor_sessions(last_seen);

CREATE INDEX IF NOT EXISTS idx_security_detected
ON security_events(detected_at);
`);

// EXPRESS CONFIGURATION
app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.urlencoded({
  extended: false,
  limit: "1mb"
}));

app.use(express.json({
  limit: "1mb"
}));

// SESSION
app.use(session({
  name: "iceman.sid",
  secret: process.env.SESSION_SECRET ||
    crypto.randomBytes(32).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 4
  }
}));

// SERVER TRAFFIC MONITORING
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

  traffic.incomingBytes += Number(
    req.get("content-length") || 0
  );

  traffic.requestTimes.push(started);

  traffic.requestTimes = traffic.requestTimes.filter(
    time => time >= Date.now() - 60000
  );

  res.on("finish", () => {
    const duration = Date.now() - started;

    traffic.outgoingBytes += Number(
      res.getHeader("content-length") || 0
    );

    traffic.responseTimes.push(duration);

    if (traffic.responseTimes.length > 1000) {
      traffic.responseTimes.shift();
    }
  });

  next();
});

// DOS / DDOS SECURITY MONITORING
const security = {
  sources: new Map(),
  suspiciousRequests: 0,
  blockedRequests: 0,
  totalEvents: 0,
  lastAttackAt: 0
};

const SECURITY_WINDOW = 60 * 1000;
const SUSPICIOUS_LIMIT = 90;
const MAX_TRACKED_SOURCES = 5000;
const MAX_SECURITY_EVENTS = 5000;

const securitySecret =
  process.env.SECURITY_HASH_SECRET ||
  process.env.SESSION_SECRET;

if (!securitySecret && process.env.NODE_ENV === "production") {
  throw new Error(
    "SECURITY_HASH_SECRET or SESSION_SECRET must be configured."
  );
}

const hashSourceAddress = address => {
  return crypto
    .createHmac(
      "sha256",
      securitySecret || "development-only-secret"
    )
    .update(String(address || "unknown"))
    .digest("hex")
    .slice(0, 24);
};

const saveSecurityEvent = db.prepare(`
  INSERT INTO security_events
  (ip_hash, event_type, request_count, route, detected_at)
  VALUES (?, ?, ?, ?, ?)
`);

function recordSecurityEvent(hash, type, count, route) {
  const now = Math.floor(Date.now() / 1000);

  try {
    saveSecurityEvent.run(
      hash,
      type,
      count,
      String(route || "/").slice(0, 150),
      now
    );

    security.totalEvents++;
    security.lastAttackAt = now;
  } catch (error) {
    console.error(
      "Security event recording failed:",
      error.message
    );
  }
}

app.use((req, res, next) => {
  const now = Date.now();

  const hash = hashSourceAddress(
    req.ip || req.socket.remoteAddress || "unknown"
  );

  let source = security.sources.get(hash);

  if (!source) {
    if (security.sources.size >= MAX_TRACKED_SOURCES) {
      const oldest = security.sources.keys().next().value;

      if (oldest) {
        security.sources.delete(oldest);
      }
    }

    source = {
      started: now,
      count: 0,
      flagged: false
    };

    security.sources.set(hash, source);
  }

  if (now - source.started > SECURITY_WINDOW) {
    source.started = now;
    source.count = 0;
    source.flagged = false;
  }

  source.count++;

  if (source.count > SUSPICIOUS_LIMIT) {
    security.suspiciousRequests++;

    if (!source.flagged) {
      source.flagged = true;

      recordSecurityEvent(
        hash,
        "SUSPICIOUS_REQUEST_SPIKE",
        source.count,
        req.path
      );
    }
  }

  res.on("finish", () => {
    if (res.statusCode === 429) {
      security.blockedRequests++;

      if (!source.rateLimitRecorded) {
        source.rateLimitRecorded = true;

        recordSecurityEvent(
          hash,
          "RATE_LIMIT_BLOCK",
          source.count,
          req.path
        );
      }
    }
  });

  next();
});

// VISITOR TRACKING
const ONLINE_WINDOW = 90;

const registerPageView = db.prepare(`
  INSERT INTO visitor_sessions
  (visitor_id, first_seen, last_seen, page_views)
  VALUES (?, ?, ?, 1)

  ON CONFLICT(visitor_id) DO UPDATE SET
    last_seen = excluded.last_seen,
    page_views = visitor_sessions.page_views + 1
`);

const updateVisitorActivity = db.prepare(`
  UPDATE visitor_sessions
  SET last_seen = ?
  WHERE visitor_id = ?
`);

app.use((req, res, next) => {
  if (
    req.path.startsWith("/api/admin") ||
    req.path === "/api/visitor/heartbeat"
  ) {
    return next();
  }

  const now = Math.floor(Date.now() / 1000);

  const visitorId = req.session.visitorId ||
    (req.session.visitorId =
      crypto.randomBytes(16).toString("hex"));

  const isPageView =
    req.method === "GET" &&
    !req.path.startsWith("/api/") &&
    !req.path.startsWith("/uploads/") &&
    !req.path.startsWith("/download/") &&
    req.accepts("html");

  try {
    if (isPageView) {
      registerPageView.run(visitorId, now, now);
    } else {
      updateVisitorActivity.run(now, visitorId);
    }
  } catch (error) {
    console.error("Visitor tracking error:", error);
  }

  next();
});

// VISITOR HEARTBEAT
app.post("/api/visitor/heartbeat", (req, res) => {
  const visitorId = req.session.visitorId;

  if (!visitorId) {
    return res.status(401).json({
      error: "Visitor session unavailable. Reload the website."
    });
  }

  const now = Math.floor(Date.now() / 1000);

  try {
    db.prepare(`
      INSERT INTO visitor_sessions
      (visitor_id, first_seen, last_seen, page_views)
      VALUES (?, ?, ?, 0)

      ON CONFLICT(visitor_id) DO UPDATE SET
        last_seen = excluded.last_seen
    `).run(visitorId, now, now);

    res.json({
      ok: true,
      online: true
    });

  } catch (error) {
    console.error("Visitor heartbeat error:", error);

    res.status(500).json({
      error: "Could not update visitor activity."
    });
  }
});

// STATIC WEBSITE FILES
app.use(express.static(path.join(ROOT, "public")));

app.use(
  "/uploads/images",
  express.static(IMAGES, {
    fallthrough: false
  })
);

// FILE UPLOAD CONFIGURATION
const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      cb(
        null,
        file.fieldname === "cover" ? IMAGES : BOOKS
      );
    },

    filename: (req, file, cb) => {
      const extension = path.extname(
        file.originalname
      ).toLowerCase();

      cb(
        null,
        crypto.randomBytes(16).toString("hex") + extension
      );
    }
  }),

  limits: {
    fileSize: 25 * 1024 * 1024,
    files: 2
  },

  fileFilter: (req, file, cb) => {
    const extension = path.extname(
      file.originalname
    ).toLowerCase();

    if (file.fieldname === "book") {
      if (
        extension !== ".pdf" ||
        file.mimetype !== "application/pdf"
      ) {
        return cb(
          new Error("Only PDF notebooks are allowed.")
        );
      }
    }

    if (file.fieldname === "cover") {
      const allowed = {
        ".jpg": ["image/jpeg"],
        ".jpeg": ["image/jpeg"],
        ".png": ["image/png"],
        ".webp": ["image/webp"]
      };

      if (
        !allowed[extension] ||
        !allowed[extension].includes(file.mimetype)
      ) {
        return cb(
          new Error("Cover must be JPG, PNG or WEBP.")
        );
      }
    }

    if (!["book", "cover"].includes(file.fieldname)) {
      return cb(new Error("Unexpected upload field."));
    }

    cb(null, true);
  }
});

// ADMIN SECURITY
const adminOnly = (req, res, next) => {
  if (req.session.admin) {
    return next();
  }

  res.status(401).json({
    error: "Admin login required."
  });
};

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: true,
  legacyHeaders: false
});

const requestLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

function validId(value) {
  return /^\d+$/.test(String(value)) &&
    Number(value) > 0;
}

function removeStoredFile(directory, filename) {
  if (!filename || path.basename(filename) !== filename) {
    return;
  }

  const filePath = path.join(directory, filename);

  if (fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
  }
}

function safeDownloadName(title) {
  const clean = String(title || "notebook")
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, "_")
    .trim()
    .slice(0, 120);

  return `${clean || "notebook"}.pdf`;
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;

  if (value < 1024) {
    return `${value} B`;
  }

  const units = ["KB", "MB", "GB", "TB"];
  let size = value / 1024;
  let index = 0;

  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index++;
  }

  return `${size.toFixed(2)} ${units[index]}`;
}

// PUBLIC CONFIGURATION
app.get("/api/config", (req, res) => {
  res.json({
    currency: process.env.CURRENCY || "GHS",
    whatsapp: process.env.WHATSAPP_NUMBER || ""
  });
});

// PUBLIC BOOK CATALOGUE
app.get("/api/books", (req, res) => {
  const books = db.prepare(`
    SELECT id, title, description, price, cover, created_at
    FROM books
    ORDER BY id DESC
  `).all();

  res.json(books);
});

// ADMIN LOGIN
app.post(
  "/api/admin/login",
  loginLimiter,
  (req, res, next) => {
    const pin = String(req.body.pin || "");
    const configuredPin = String(process.env.ADMIN_PIN || "");

    const supplied = Buffer.from(pin);
    const expected = Buffer.from(configuredPin);

    const correct =
      supplied.length > 0 &&
      supplied.length === expected.length &&
      crypto.timingSafeEqual(supplied, expected);

    if (!correct) {
      return res.status(403).json({
        error: "Incorrect PIN."
      });
    }

    req.session.regenerate(error => {
      if (error) return next(error);

      req.session.admin = true;

      req.session.save(error => {
        if (error) return next(error);

        res.json({ ok: true });
      });
    });
  }
);

app.get("/api/admin/session", (req, res) => {
  res.json({
    loggedIn: !!req.session.admin
  });
});

app.post("/api/admin/logout", adminOnly, (req, res) => {
  req.session.destroy(error => {
    if (error) {
      return res.status(500).json({
        error: "Logout failed."
      });
    }

    res.clearCookie("iceman.sid");
    res.json({ ok: true });
  });
});

// ADMIN BOOK LIST
app.get("/api/admin/books", adminOnly, (req, res) => {
  res.json(db.prepare(`
    SELECT *
    FROM books
    ORDER BY id DESC
  `).all());
});

// UPLOAD NOTEBOOK
app.post(
  "/api/admin/books",
  adminOnly,
  upload.fields([
    { name: "book", maxCount: 1 },
    { name: "cover", maxCount: 1 }
  ]),
  (req, res) => {
    const title = String(req.body.title || "").trim();
    const description = String(
      req.body.description || ""
    ).trim();

    const amount = Number(req.body.price || 0);

    const bookFile = req.files?.book?.[0];
    const coverFile = req.files?.cover?.[0];

    if (
      !title ||
      !description ||
      !bookFile ||
      title.length > 200 ||
      description.length > 10000
    ) {
      if (bookFile) {
        removeStoredFile(BOOKS, bookFile.filename);
      }

      if (coverFile) {
        removeStoredFile(IMAGES, coverFile.filename);
      }

      return res.status(400).json({
        error: "Enter a valid title, description and PDF notebook."
      });
    }

    if (!Number.isFinite(amount) || amount < 0) {
      removeStoredFile(BOOKS, bookFile.filename);

      if (coverFile) {
        removeStoredFile(IMAGES, coverFile.filename);
      }

      return res.status(400).json({
        error: "Enter a valid price."
      });
    }

    try {
      const info = db.prepare(`
        INSERT INTO books
        (title, description, price, filename, cover)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        title,
        description,
        amount,
        bookFile.filename,
        coverFile?.filename || null
      );

      res.json({
        ok: true,
        id: info.lastInsertRowid,
        message: "Notebook published successfully."
      });

    } catch (error) {
      removeStoredFile(BOOKS, bookFile.filename);

      if (coverFile) {
        removeStoredFile(IMAGES, coverFile.filename);
      }

      throw error;
    }
  }
);

// EDIT NOTEBOOK
app.put(
  "/api/admin/books/:id",
  adminOnly,
  (req, res, next) => {
    if (!validId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid book ID."
      });
    }

    next();
  },

  upload.fields([
    { name: "book", maxCount: 1 },
    { name: "cover", maxCount: 1 }
  ]),

  (req, res) => {
    const book = db.prepare(`
      SELECT *
      FROM books
      WHERE id = ?
    `).get(req.params.id);

    const newBook = req.files?.book?.[0];
    const newCover = req.files?.cover?.[0];

    if (!book) {
      if (newBook) {
        removeStoredFile(BOOKS, newBook.filename);
      }

      if (newCover) {
        removeStoredFile(IMAGES, newCover.filename);
      }

      return res.status(404).json({
        error: "Book not found."
      });
    }

    const title = String(
      req.body.title ?? book.title
    ).trim();

    const description = String(
      req.body.description ?? book.description
    ).trim();

    const amount = Number(
      req.body.price ?? book.price
    );

    if (
      !title ||
      !description ||
      title.length > 200 ||
      description.length > 10000 ||
      !Number.isFinite(amount) ||
      amount < 0
    ) {
      if (newBook) {
        removeStoredFile(BOOKS, newBook.filename);
      }

      if (newCover) {
        removeStoredFile(IMAGES, newCover.filename);
      }

      return res.status(400).json({
        error: "Enter a valid title, description and price."
      });
    }

    const filename = newBook?.filename || book.filename;
    const cover = newCover?.filename || book.cover;

    try {
      db.prepare(`
        UPDATE books
        SET title = ?,
            description = ?,
            price = ?,
            filename = ?,
            cover = ?
        WHERE id = ?
      `).run(
        title,
        description,
        amount,
        filename,
        cover,
        book.id
      );

    } catch (error) {
      if (newBook) {
        removeStoredFile(BOOKS, newBook.filename);
      }

      if (newCover) {
        removeStoredFile(IMAGES, newCover.filename);
      }

      throw error;
    }

    if (newBook) {
      removeStoredFile(BOOKS, book.filename);
    }

    if (newCover && book.cover) {
      removeStoredFile(IMAGES, book.cover);
    }

    res.json({ ok: true });
  }
);

// DELETE NOTEBOOK
app.delete("/api/admin/books/:id", adminOnly, (req, res) => {
  if (!validId(req.params.id)) {
    return res.status(400).json({
      error: "Invalid book ID."
    });
  }

  const book = db.prepare(`
    SELECT *
    FROM books
    WHERE id = ?
  `).get(req.params.id);

  if (!book) {
    return res.status(404).json({
      error: "Book not found."
    });
  }

  db.transaction(() => {
    db.prepare(
      "DELETE FROM requests WHERE book_id = ?"
    ).run(book.id);

    db.prepare(
      "DELETE FROM books WHERE id = ?"
    ).run(book.id);
  })();

  removeStoredFile(BOOKS, book.filename);
  removeStoredFile(IMAGES, book.cover);

  res.json({ ok: true });
});

// CUSTOMER PURCHASE REQUEST
app.post(
  "/api/requests",
  requestLimiter,
  (req, res) => {
    const bookId = Number(req.body.bookId);

    if (!validId(bookId)) {
      return res.status(400).json({
        error: "Invalid book."
      });
    }

    const book = db.prepare(`
      SELECT *
      FROM books
      WHERE id = ?
    `).get(bookId);

    if (!book) {
      return res.status(404).json({
        error: "Book not found."
      });
    }

    if (book.price <= 0) {
      return res.status(400).json({
        error: "This notebook is free. Download it directly."
      });
    }

    const name = String(
      req.body.name || ""
    ).trim();

    const phone = String(
      req.body.phone || ""
    ).replace(/[^\d+]/g, "");

    if (
      name.length < 2 ||
      name.length > 100 ||
      phone.replace(/\D/g, "").length < 9
    ) {
      return res.status(400).json({
        error: "Enter your name and a valid WhatsApp number."
      });
    }

    const info = db.prepare(`
      INSERT INTO requests
      (book_id, buyer_name, phone)
      VALUES (?, ?, ?)
    `).run(book.id, name, phone);

    res.json({
      ok: true,
      requestId: info.lastInsertRowid,
      message: "Request sent. The admin will review your payment."
    });
  }
);

// ADMIN PURCHASE REQUESTS
app.get("/api/admin/requests", adminOnly, (req, res) => {
  res.json(db.prepare(`
    SELECT requests.*,
           books.title AS book_title,
           books.price
    FROM requests
    JOIN books ON books.id = requests.book_id
    ORDER BY requests.id DESC
  `).all());
});

// APPROVE PURCHASE
app.post(
  "/api/admin/requests/:id/approve",
  adminOnly,
  (req, res) => {
    if (!validId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid request ID."
      });
    }

    const item = db.prepare(`
      SELECT requests.*,
             books.filename,
             books.title
      FROM requests
      JOIN books ON books.id = requests.book_id
      WHERE requests.id = ?
    `).get(req.params.id);

    if (!item) {
      return res.status(404).json({
        error: "Request not found."
      });
    }

    if (item.status !== "pending") {
      return res.status(400).json({
        error: "This request has already been processed."
      });
    }

    const token = crypto.randomBytes(32).toString("hex");

    const update = db.prepare(`
      UPDATE requests
      SET status = 'approved',
          token = ?
      WHERE id = ? AND status = 'pending'
    `).run(token, item.id);

    if (!update.changes) {
      return res.status(409).json({
        error: "This request has already been processed."
      });
    }

    const link =
      `${req.protocol}://${req.get("host")}/download/${token}`;

    const digits = item.phone.replace(/\D/g, "");

    const whatsappUrl =
      `https://wa.me/${digits}?text=` +
      encodeURIComponent(
        "Your payment has been approved for " +
        item.title +
        ". Download your notebook here: " +
        link
      );

    res.json({
      ok: true,
      downloadUrl: link,
      whatsappUrl
    });
  }
);

// REJECT PURCHASE
app.post(
  "/api/admin/requests/:id/reject",
  adminOnly,
  (req, res) => {
    if (!validId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid request ID."
      });
    }

    const info = db.prepare(`
      UPDATE requests
      SET status = 'rejected',
          token = NULL
      WHERE id = ? AND status = 'pending'
    `).run(req.params.id);

    if (!info.changes) {
      return res.status(404).json({
        error: "Pending request not found."
      });
    }

    res.json({ ok: true });
  }
);

// PAID DOWNLOAD
app.get("/download/:token", (req, res) => {
  const item = db.prepare(`
    SELECT requests.status,
           books.filename,
           books.title
    FROM requests
    JOIN books ON books.id = requests.book_id
    WHERE requests.token = ?
  `).get(req.params.token);

  if (!item || item.status !== "approved") {
    return res.status(404).send(
      "This download link is invalid or unavailable."
    );
  }

  const filePath = path.join(
    BOOKS,
    path.basename(item.filename)
  );

  if (!fs.existsSync(filePath)) {
    return res.status(404).send(
      "Notebook file is unavailable."
    );
  }

  res.download(
    filePath,
    safeDownloadName(item.title)
  );
});

// FREE DOWNLOAD
app.get("/download/free/:id", (req, res) => {
  if (!validId(req.params.id)) {
    return res.status(400).send("Invalid notebook ID.");
  }

  const book = db.prepare(`
    SELECT *
    FROM books
    WHERE id = ? AND price = 0
  `).get(req.params.id);

  if (!book) {
    return res.status(404).send(
      "Free notebook not found."
    );
  }

  const filePath = path.join(
    BOOKS,
    path.basename(book.filename)
  );

  if (!fs.existsSync(filePath)) {
    return res.status(404).send(
      "Notebook file is unavailable."
    );
  }

  res.download(
    filePath,
    safeDownloadName(book.title)
  );
});

// ADMIN DASHBOARD STATISTICS
app.get(
  "/api/admin/dashboard",
  adminOnly,
  (req, res) => {
    const now = Math.floor(Date.now() / 1000);

    const visitors = db.prepare(`
      SELECT
        COUNT(*) AS totalVisitors,

        COALESCE(SUM(page_views), 0)
          AS totalPageViews,

        SUM(
          CASE WHEN last_seen >= ?
          THEN 1 ELSE 0 END
        ) AS onlineVisitors,

        SUM(
          CASE WHEN date(first_seen, 'unixepoch') = date('now')
          THEN 1 ELSE 0 END
        ) AS todayVisitors,

        SUM(
          CASE
            WHEN strftime('%Y-%m', first_seen, 'unixepoch') =
                 strftime('%Y-%m', 'now')
            THEN 1 ELSE 0
          END
        ) AS monthVisitors

      FROM visitor_sessions
    `).get(now - ONLINE_WINDOW);

    const totalVisitors = Number(
      visitors.totalVisitors || 0
    );

    const onlineVisitors = Number(
      visitors.onlineVisitors || 0
    );

    const offlineVisitors = Math.max(
      0,
      totalVisitors - onlineVisitors
    );

    const bookCount = db.prepare(`
      SELECT COUNT(*) AS total
      FROM books
    `).get().total;

    const requestCounts = db.prepare(`
      SELECT
        COUNT(*) AS total,

        SUM(
          CASE WHEN status = 'pending'
          THEN 1 ELSE 0 END
        ) AS pending,

        SUM(
          CASE WHEN status = 'approved'
          THEN 1 ELSE 0 END
        ) AS approved,

        SUM(
          CASE WHEN status = 'rejected'
          THEN 1 ELSE 0 END
        ) AS rejected

      FROM requests
    `).get();

    const averageResponseTime =
      traffic.responseTimes.length
        ? Math.round(
            traffic.responseTimes.reduce(
              (a, b) => a + b,
              0
            ) / traffic.responseTimes.length
          )
        : 0;

    const databaseCheck = db.prepare(
      "SELECT 1 AS ok"
    ).get();

    const uptimeSeconds = Math.floor(
      process.uptime()
    );

    const days = Math.floor(
      uptimeSeconds / 86400
    );

    const hours = Math.floor(
      (uptimeSeconds % 86400) / 3600
    );

    const minutes = Math.floor(
      (uptimeSeconds % 3600) / 60
    );

    const seconds = uptimeSeconds % 60;

    const memory = process.memoryUsage();

    res.setHeader("Cache-Control", "no-store");

    res.json({
      onlineVisitors,
      offlineVisitors,
      totalVisitors,

      todayVisitors: Number(
        visitors.todayVisitors || 0
      ),

      monthlyVisitors: Number(
        visitors.monthVisitors || 0
      ),

      pageViews: Number(
        visitors.totalPageViews || 0
      ),

      totalBooks: Number(bookCount || 0),

      totalRequests: Number(
        requestCounts.total || 0
      ),

      pendingRequests: Number(
        requestCounts.pending || 0
      ),

      approvedRequests: Number(
        requestCounts.approved || 0
      ),

      rejectedRequests: Number(
        requestCounts.rejected || 0
      ),

      registeredUsersAvailable: false,
      registeredUsers: null,

      uptime:
        `${days}d ${hours}h ${minutes}m ${seconds}s`,

      requestRate: traffic.requestTimes.filter(
        time => time >= Date.now() - 60000
      ).length,

      totalRequestsHandled: traffic.totalRequests,

      incomingBytes: formatBytes(
        traffic.incomingBytes
      ),

      outgoingBytes: formatBytes(
        traffic.outgoingBytes
      ),

      averageResponseTime:
        `${averageResponseTime} ms`,

      databaseStatus:
        databaseCheck?.ok ? "Connected" : "Unavailable",

      serverStatus: "Online",

      memoryUsage: formatBytes(memory.heapUsed),

      totalMemory: formatBytes(memory.heapTotal),

      suspiciousRequests: security.suspiciousRequests,
      blockedRequests: security.blockedRequests,
      securityEvents: security.totalEvents,
      trackedSources: security.sources.size,
      lastAttackAt: security.lastAttackAt
    });
  }
);

// ADMIN SECURITY EVENTS
app.get(
  "/api/admin/security",
  adminOnly,
  (req, res) => {
    const events = db.prepare(`
      SELECT
        id,
        ip_hash,
        event_type,
        request_count,
        route,
        detected_at
      FROM security_events
      ORDER BY id DESC
      LIMIT 100
    `).all();

    const activeSources = [];

    const now = Date.now();

    for (const [hash, source] of security.sources) {
      if (now - source.started <= SECURITY_WINDOW) {
        activeSources.push({
          identifier: hash,
          requests: source.count,
          suspicious: source.flagged
        });
      }
    }

    res.setHeader("Cache-Control", "no-store");

    res.json({
      suspiciousRequests: security.suspiciousRequests,
      blockedRequests: security.blockedRequests,
      totalEvents: security.totalEvents,
      trackedSources: activeSources.length,
      lastAttackAt: security.lastAttackAt,
      events,
      activeSources
    });
  }
);

// SECURITY MONITOR CLEANUP
const securityCleanup = setInterval(() => {
  const now = Date.now();

  for (const [hash, source] of security.sources) {
    if (now - source.started > SECURITY_WINDOW * 2) {
      security.sources.delete(hash);
    }
  }

  try {
    db.prepare(`
      DELETE FROM security_events
      WHERE id NOT IN (
        SELECT id
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
      )
    `).run(MAX_SECURITY_EVENTS);
  } catch (error) {
    console.error(
      "Security cleanup failed:",
      error.message
    );
  }

}, 5 * 60 * 1000);

securityCleanup.unref();

// NOT FOUND
app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({
      error: "API endpoint not found."
    });
  }

  res.status(404).send("Page not found.");
});

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error("Server error:", err);

  if (res.headersSent) {
    return next(err);
  }

  const status = err instanceof multer.MulterError
    ? 400
    : err.message?.includes("Only PDF") ||
      err.message?.includes("Cover must") ||
      err.message?.includes("Unexpected upload")
      ? 400
      : 500;

  res.status(status).json({
    error: status === 500
      ? "A server error occurred. Please try again."
      : err.message
  });
});

// START SERVER
app.listen(PORT, () => {
  console.log(
    `ICEMAN BOOK HUB running on port ${PORT}`
  );

  console.log(`Database directory: ${DATA}`);
  console.log(`Book storage directory: ${BOOKS}`);
  console.log(`Image storage directory: ${IMAGES}`);
  console.log("Security monitoring: enabled");
});
