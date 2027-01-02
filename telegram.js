// Telegram bot using the official Bot API (no extra packages).
// Token and admin chat ID come from environment variables only.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

module.exports = function startTelegram({ db, siteUrl, currency, BOOKS, IMAGES, removeStoredFile, getStatus }) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const adminId = String(process.env.TELEGRAM_ADMIN_CHAT_ID || "");
  if (!token) {
    console.log("Telegram bot: off (set TELEGRAM_BOT_TOKEN to enable)");
    return { alert: () => {} };
  }

  async function call(method, body, timeout = 15000) {
    const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeout)
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.description || "Telegram request failed");
    return data.result;
  }

  const send = (chatId, text, extra = {}) =>
    call("sendMessage", { chat_id: chatId, text: text.slice(0, 4000), ...extra })
      .catch(err => console.error("Telegram send failed:", err.message));

  // At most one alert of each kind per minute, so an attack cannot flood your phone.
  const lastSent = new Map();
  function alert(kind, text) {
    if (!adminId || Date.now() - (lastSent.get(kind) || 0) < 60000) return;
    lastSent.set(kind, Date.now());
    send(adminId, text);
  }

  // Telegram only accepts public http(s) links in buttons.
  const button = () => /^https:\/\//.test(siteUrl)
    ? { reply_markup: { inline_keyboard: [[{ text: "📚 Open library", url: siteUrl }]] } }
    : {};

  const keys = rows => ({ reply_markup: { inline_keyboard: rows } });
  const key = (text, data) => ({ text, callback_data: data });
  const count = sql => db.prepare(sql).get().n;
  const when = seconds => new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ");
  const menu = () => keys([
    [key("🛡 Security", "sec"), key("🚨 Events", "events")],
    [key("🌐 Active sources", "sources"), key("⇩ Export CSV", "csv")],
    [key("📚 Books", "books"), key("🛒 Requests", "requests")],
    [key("➕ How to publish", "help")]
  ]);

  async function download(fileId, dir, ext, isPdf) {
    const info = await call("getFile", { file_id: fileId });
    const res = await fetch(`https://api.telegram.org/file/bot${token}/${info.file_path}`,
      { signal: AbortSignal.timeout(60000) });
    if (!res.ok) throw new Error("Download failed.");
    const data = Buffer.from(await res.arrayBuffer());
    if (isPdf && data.subarray(0, 5).toString() !== "%PDF-") throw new Error("That file is not a real PDF.");
    const name = crypto.randomBytes(16).toString("hex") + ext;
    fs.writeFileSync(path.join(dir, name), data);
    return name;
  }

  let pending = null; // { type: "cover" | "file", id }: the book waiting for an upload

  const ADMIN_COMMANDS = [
    ["menu", "Admin console buttons"],
    ["help", "All commands and examples"],
    ["dashboard", "Full overview"],
    ["visitors", "Visitor analytics"],
    ["server", "Server health and traffic"],
    ["security", "Security summary"],
    ["events", "Latest security events"],
    ["failed", "Failed logins"],
    ["sources", "Active traffic sources"],
    ["checks", "System checks"],
    ["export", "Security events as CSV"],
    ["books", "All books"],
    ["publish", "How to publish a book"],
    ["book", "Book details: /book ID"],
    ["settitle", "/settitle ID new title"],
    ["setprice", "/setprice ID amount"],
    ["setdesc", "/setdesc ID new description"],
    ["setcover", "/setcover ID then send photo"],
    ["setfile", "/setfile ID then send PDF"],
    ["delete", "Delete a book: /delete ID"],
    ["requests", "Pending purchase requests"],
    ["history", "Recent requests"],
    ["approve", "/approve request-ID"],
    ["reject", "/reject request-ID"],
    ["users", "Registered users: /users page"],
    ["deluser", "Delete a user: /deluser ID"],
    ["cancel", "Cancel a waiting upload"]
  ];

  const total = (table, where = "1") => count(`SELECT COUNT(*) n FROM ${table} WHERE ${where}`);
  function visitorText() {
    const online = total("visitor_sessions", "last_seen >= unixepoch()-90");
    const all = total("visitor_sessions");
    return `👥 VISITORS\nOnline: ${online}\nOffline: ${all - online}\nTotal: ${all}\n` +
      `Today: ${total("visitor_sessions", "date(first_seen,'unixepoch')=date('now')")}\n` +
      `This month: ${total("visitor_sessions", "strftime('%Y-%m',first_seen,'unixepoch')=strftime('%Y-%m','now')")}\n` +
      `Page views: ${count("SELECT COALESCE(SUM(page_views),0) n FROM visitor_sessions")}\n` +
      `Registered users: ${total("users")}`;
  }
  function serverText() {
    const s = getStatus();
    return `🖥 SERVER\nStatus: Online\nDatabase: Connected\n` +
      `Uptime: ${Math.floor(s.uptime / 86400)}d ${Math.floor(s.uptime / 3600) % 24}h ${Math.floor(s.uptime / 60) % 60}m\n` +
      `Requests/minute: ${s.requestsPerMinute}\nRequests handled: ${s.totalHandled}\n` +
      `Incoming: ${s.incoming}\nOutgoing: ${s.outgoing}\n` +
      `Average response: ${s.responseMs} ms\nMemory: ${s.memory} of ${s.memoryTotal}`;
  }
  const salesText = () => `🛒 SALES\nBooks: ${total("books")}\nRequests: ${total("requests")}\n` +
    `Pending: ${total("requests", "status='pending'")}\nApproved: ${total("requests", "status='approved'")}\n` +
    `Rejected: ${total("requests", "status='rejected'")}`;

  async function runCommand(chatId, name, args) {
    const [first = "", ...others] = args.split(/\s+/);
    const id = /^\d+$/.test(first) ? Number(first) : 0;
    const value = args.slice(first.length).trim();
    const button = { security: "sec", events: "events", sources: "sources", export: "csv",
      books: "books", requests: "requests", publish: "help" }[name];
    if (button) return onButton(chatId, button);
    if (["start", "menu", "admin"].includes(name)) return send(chatId, "❄ ICEMAN // ADMIN CONSOLE\n/help shows every command.", menu());
    if (name === "help") return send(chatId, ADMIN_COMMANDS.map(([c, d]) => `/${c} – ${d}`).join("\n"));
    if (name === "dashboard" || name === "stats") return send(chatId, [visitorText(), salesText(), serverText()].join("\n\n"), menu());
    if (name === "visitors") return send(chatId, visitorText(), menu());
    if (name === "server") return send(chatId, serverText(), menu());
    if (name === "failed") {
      const rows = db.prepare("SELECT * FROM security_events WHERE event_type LIKE 'FAILED%' ORDER BY id DESC LIMIT 10").all();
      return send(chatId, rows.map(e => `${when(e.detected_at)} UTC\n${e.event_type}\nSource ${e.ip_hash}`).join("\n\n") || "No failed logins.", menu());
    }
    if (name === "checks") {
      let ok = false;
      try { ok = Boolean(db.prepare("SELECT 1 AS ok").get()); } catch {}
      return send(chatId, `🔎 CHECKS\nDatabase: ${ok ? "OK" : "FAILED"}\nBook folder: ${fs.existsSync(BOOKS) ? "OK" : "MISSING"}\n` +
        `Image folder: ${fs.existsSync(IMAGES) ? "OK" : "MISSING"}\nPublic address: ${siteUrl || "not set"}\nWeb admin: OFF\n` +
        "These are health checks, not a penetration test.", menu());
    }
    if (name === "cancel") { pending = null; return send(chatId, "Cancelled.", menu()); }
    if (name === "history") {
      const rows = db.prepare(`SELECT requests.id,buyer_name,status,title FROM requests
        JOIN books ON books.id=book_id ORDER BY requests.id DESC LIMIT 20`).all();
      return send(chatId, rows.map(r => `#${r.id} ${r.title} · ${r.buyer_name} · ${r.status}`).join("\n") || "No requests yet.");
    }
    if (name === "users") {
      const page = Math.max(1, id);
      const rows = db.prepare("SELECT id,name,email,last_login FROM users ORDER BY id DESC LIMIT 20 OFFSET ?").all((page - 1) * 20);
      return send(chatId, rows.map(u => `ID ${u.id}: ${u.name}\n${u.email}\nLast login: ${u.last_login || "never"}`).join("\n\n") || "No users on this page.");
    }
    if (["approve", "reject"].includes(name)) {
      if (!id) return send(chatId, `Use: /${name} request-ID (see /requests)`);
      return onButton(chatId, `${name === "approve" ? "ok" : "no"}:${id}`);
    }
    if (name === "deluser") {
      const user = id && db.prepare("SELECT id,email FROM users WHERE id=?").get(id);
      if (!user) return send(chatId, "Use: /deluser ID (see /users)");
      return send(chatId, `Delete user ${user.email}?`, keys([[key("Yes, delete", `udel:${user.id}`), key("Cancel", "sec")]]));
    }
    if (["book", "delete", "settitle", "setprice", "setdesc", "setcover", "setfile"].includes(name)) {
      const book = id && db.prepare("SELECT * FROM books WHERE id=?").get(id);
      if (!book) return send(chatId, `Use: /${name} ID (see /books for IDs)`);
      if (name === "book") return send(chatId, `ID ${book.id}: ${book.title}\nPrice: ${book.price > 0 ? `${currency} ${book.price}` : "FREE"}\n` +
        `Cover: ${book.cover ? "yes" : "no"}\n\n${book.description}`);
      if (name === "delete") return onButton(chatId, `ask:${book.id}`);
      if (name === "setcover" || name === "setfile") {
        pending = { type: name.slice(3), id: book.id };
        return send(chatId, `Now send the new ${name === "setcover" ? "photo" : "PDF"} for "${book.title}", or /cancel.`);
      }
      const column = { settitle: "title", setprice: "price", setdesc: "description" }[name];
      let next = value;
      if (name === "setprice") next = value && Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : null;
      if (next === null || next === "" || (name === "settitle" && value.length > 200) || value.length > 10000) {
        return send(chatId, `Use: /${name} ${book.id} new value`);
      }
      db.prepare(`UPDATE books SET ${column}=? WHERE id=?`).run(next, book.id);
      return send(chatId, `✅ Updated ${column} for book ${book.id}.`);
    }
    return send(chatId, "Unknown command. Send /help.");
  }

  async function replaceFile(chatId, document) {
    const book = db.prepare("SELECT * FROM books WHERE id=?").get(pending.id);
    if (!book) { pending = null; return send(chatId, "Book not found."); }
    if (document.file_size > 20 * 1024 * 1024) return send(chatId, "Telegram bots can only receive files up to 20 MB.");
    const filename = await download(document.file_id, BOOKS, ".pdf", true);
    db.prepare("UPDATE books SET filename=? WHERE id=?").run(filename, book.id);
    removeStoredFile(BOOKS, book.filename);
    pending = null;
    return send(chatId, `✅ New PDF saved for ${book.title}`, menu());
  }

  async function publish(chatId, message) {
    const [title, price, ...rest] = String(message.caption || "").split("|").map(s => s.trim());
    const description = rest.join(" | ");
    const amount = price ? Number(price) : NaN;
    if (!/\.pdf$/i.test(message.document.file_name || "") || !title || title.length > 200 ||
        !description || !Number.isFinite(amount) || amount < 0) {
      return send(chatId, "Send a PDF with this caption:\nTitle | Price | Description\nUse price 0 for free.");
    }
    if (message.document.file_size > 20 * 1024 * 1024) return send(chatId, "Telegram bots can only receive files up to 20 MB.");
    const filename = await download(message.document.file_id, BOOKS, ".pdf", true);
    const added = db.prepare("INSERT INTO books(title,description,price,filename) VALUES(?,?,?,?)")
      .run(title, description, amount, filename).lastInsertRowid;
    pending = { type: "cover", id: added };
    return send(chatId, `✅ Published: ${title} (ID ${added})\nNow send a photo for its cover, or skip.`, menu());
  }

  async function setCover(chatId, photos) {
    const book = pending?.type === "cover" && db.prepare("SELECT * FROM books WHERE id=?").get(pending.id);
    if (!book) return send(chatId, "Use /setcover ID first, then send the photo.");
    const cover = await download(photos[photos.length - 1].file_id, IMAGES, ".jpg");
    db.prepare("UPDATE books SET cover=? WHERE id=?").run(cover, book.id);
    removeStoredFile(IMAGES, book.cover);
    pending = null;
    return send(chatId, `✅ Cover added to ${book.title}`, menu());
  }

  async function exportCsv(chatId) {
    const rows = db.prepare("SELECT * FROM security_events ORDER BY id DESC LIMIT 5000").all();
    const cell = v => {
      let t = String(v ?? "");
      if (/^\s*[=+\-@]/.test(t)) t = "'" + t;
      return `"${t.replace(/"/g, '""')}"`;
    };
    const columns = ["detected_at", "event_type", "ip_hash", "method", "route", "request_count", "user_agent", "details"];
    const csv = [columns.join(","), ...rows.map(r => columns.map(c => cell(c === "detected_at" ? when(r[c]) : r[c])).join(","))].join("\r\n");
    const form = new FormData();
    form.set("chat_id", String(chatId));
    form.set("document", new Blob([csv], { type: "text/csv" }), "security-events.csv");
    const res = await fetch(`https://api.telegram.org/bot${token}/sendDocument`, { method: "POST", body: form });
    if (!res.ok) throw new Error("Could not send the file.");
  }

  async function onButton(chatId, data) {
    const [action, id] = data.split(":");
    if (action === "sec") {
      const s = getStatus();
      return send(chatId,
        `🛡 SECURITY DASHBOARD\n` +
        `Events (24h): ${count("SELECT COUNT(*) n FROM security_events WHERE detected_at > unixepoch()-86400")}\n` +
        `Failed logins (24h): ${count("SELECT COUNT(*) n FROM security_events WHERE event_type LIKE 'FAILED%' AND detected_at > unixepoch()-86400")}\n` +
        `Blocked login tries: ${s.blocked}\nRequests/minute: ${s.requestsPerMinute}\n` +
        `Active sources: ${s.sources.length}\nUptime: ${Math.floor(s.uptime / 3600)}h ${Math.floor(s.uptime / 60) % 60}m`, menu());
    }
    if (action === "events") {
      const events = db.prepare("SELECT * FROM security_events ORDER BY id DESC LIMIT 10").all();
      return send(chatId, events.map(e =>
        `${when(e.detected_at)} UTC\n${e.event_type}\n${e.route} · source ${e.ip_hash}`).join("\n\n") || "No events recorded.", menu());
    }
    if (action === "sources") {
      const list = getStatus().sources.slice(0, 15).map(([hash, item]) =>
        `${item.flagged ? "🚩" : "•"} ${hash}: ${item.count} requests`);
      return send(chatId, list.join("\n") || "No active sources.", menu());
    }
    if (action === "csv") return exportCsv(chatId);
    if (action === "help") return send(chatId,
      "Attach a PDF (as a file, max 20 MB) with this caption:\nTitle | Price | Description\n\nThen send a photo for the cover.");
    if (action === "udel") {
      db.prepare("DELETE FROM users WHERE id=?").run(Number(id));
      return send(chatId, "User deleted.", menu());
    }
    if (action === "books") {
      const books = db.prepare("SELECT id,title,price FROM books ORDER BY id DESC LIMIT 30").all();
      return send(chatId, books.length ? "Tap a book to delete it:" : "No books yet.",
        keys(books.map(b => [key(`🗑 ID ${b.id}: ${b.title} (${b.price > 0 ? b.price : "FREE"})`, `ask:${b.id}`)])));
    }
    if (action === "ask" || action === "del") {
      const book = db.prepare("SELECT * FROM books WHERE id=?").get(Number(id));
      if (!book) return send(chatId, "Book not found.", menu());
      if (action === "ask") return send(chatId, `Delete "${book.title}" permanently?`,
        keys([[key("Yes, delete", `del:${book.id}`), key("Cancel", "sec")]]));
      db.prepare("DELETE FROM requests WHERE book_id=?").run(book.id);
      db.prepare("DELETE FROM books WHERE id=?").run(book.id);
      removeStoredFile(BOOKS, book.filename);
      removeStoredFile(IMAGES, book.cover);
      return send(chatId, `Deleted ${book.title}`, menu());
    }
    if (action === "requests") {
      const items = db.prepare(`SELECT requests.id,buyer_name,phone,title FROM requests
        JOIN books ON books.id=book_id WHERE status='pending' ORDER BY requests.id LIMIT 10`).all();
      if (!items.length) return send(chatId, "No pending requests.", menu());
      for (const r of items) await send(chatId, `#${r.id} ${r.title}\n${r.buyer_name} · ${r.phone}\nApprove only after you confirm payment.`,
        keys([[key("✅ Paid, approve", `ok:${r.id}`), key("✖ Reject", `no:${r.id}`)]]));
      return;
    }
    if (action === "ok" || action === "no") {
      const item = db.prepare(`SELECT requests.phone,title FROM requests JOIN books ON books.id=book_id
        WHERE requests.id=? AND status='pending'`).get(Number(id));
      if (!item) return send(chatId, "Already processed or not found.");
      if (action === "no") {
        db.prepare("UPDATE requests SET status='rejected' WHERE id=?").run(Number(id));
        return send(chatId, `Request #${id} rejected.`, menu());
      }
      if (!siteUrl) return send(chatId, "Set SITE_URL first so I can create the download link.");
      const secret = crypto.randomBytes(32).toString("hex");
      db.prepare("UPDATE requests SET status='approved',token=? WHERE id=?").run(secret, Number(id));
      const link = `${siteUrl}/download/${secret}`;
      // Local Ghana numbers (0XXXXXXXXX) need the country code for WhatsApp.
      const digits = item.phone.replace(/\D/g, "").replace(/^0(?=\d{9}$)/, "233");
      const text = `Your payment has been approved for ${item.title}. Download: ${link}`;
      return send(chatId, `Approved. Download link:\n${link}`,
        keys([[{ text: "Send on WhatsApp", url: `https://wa.me/${digits}?text=${encodeURIComponent(text)}` }]]));
    }
  }

  async function handle(message) {
    const chatId = message.chat.id;
    const command = String(message.text || "").split(/[\s@]/)[0].toLowerCase();
    const isAdmin = message.chat.type === "private" && String(chatId) === adminId;

    if (isAdmin && message.document) {
      return pending?.type === "file" ? replaceFile(chatId, message.document) : publish(chatId, message);
    }
    if (isAdmin && message.photo) return setCover(chatId, message.photo);
    if (command === "/id") return send(chatId, `Your chat ID: ${chatId}`);
    if (isAdmin && command.startsWith("/") && command !== "/id") {
      const args = String(message.text).trim().replace(/^\S+\s*/, "");
      return runCommand(chatId, command.slice(1), args);
    }
    if (command === "/books") {
      const books = db.prepare("SELECT title,price FROM books ORDER BY id DESC LIMIT 30").all();
      const list = books.map(b => `• ${b.title} — ${b.price > 0 ? `${currency} ${b.price.toFixed(2)}` : "FREE"}`);
      return send(chatId, list.length ? list.join("\n") : "No books published yet.", button());
    }
    return send(chatId, "❄ Welcome to ICEMAN BOOK HUB.\n/books – see the library", button());
  }

  // Fill Telegram's command menu: everyone sees two commands, you see them all.
  const menuItems = list => list.map(([command, description]) => ({ command, description }));
  call("setMyCommands", { commands: menuItems([["books", "See the library"], ["start", "Welcome"]]) })
    .then(() => adminId && call("setMyCommands", {
      scope: { type: "chat", chat_id: Number(adminId) }, commands: menuItems(ADMIN_COMMANDS)
    }))
    .catch(err => console.error("Telegram command menu:", err.message));

  (async () => {
    let offset = 0;
    for (;;) {
      try {
        const updates = await call("getUpdates",
          { offset, timeout: 30, allowed_updates: ["message", "callback_query"] }, 40000);
        for (const update of updates) {
          offset = update.update_id + 1;
          try {
            if (update.message) await handle(update.message);
            const press = update.callback_query;
            if (press) {
              await call("answerCallbackQuery", { callback_query_id: press.id }).catch(() => {});
              // Buttons work only for you, in your private chat with the bot.
              if (String(press.from.id) === adminId && String(press.message?.chat.id) === adminId) {
                await onButton(press.from.id, String(press.data));
              }
            }
          } catch (err) {
            console.error("Telegram command error:", err.message);
            if (adminId) await send(adminId, "Something went wrong: " + err.message.slice(0, 200));
          }
        }
      } catch (err) {
        console.error("Telegram polling error:", err.message);
        await new Promise(resolve => setTimeout(resolve, 5000));
      }
    }
  })();

  console.log("Telegram bot: on");
  return { alert };
};
