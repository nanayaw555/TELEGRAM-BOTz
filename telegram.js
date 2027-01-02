// Telegram bot using the official Bot API (no extra packages).
// Token and admin chat ID come from environment variables only.
module.exports = function startTelegram({ db, siteUrl, currency }) {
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

  function handle(message) {
    const chatId = message.chat.id;
    const command = String(message.text || "").split(/[\s@]/)[0].toLowerCase();
    const isAdmin = message.chat.type === "private" && String(chatId) === adminId;

    if (command === "/id") return send(chatId, `Your chat ID: ${chatId}`);
    if (command === "/books") {
      const books = db.prepare("SELECT title,price FROM books ORDER BY id DESC LIMIT 30").all();
      const list = books.map(b => `• ${b.title} — ${b.price > 0 ? `${currency} ${b.price.toFixed(2)}` : "FREE"}`);
      return send(chatId, list.length ? list.join("\n") : "No books published yet.", button());
    }
    if (command === "/stats" && isAdmin) {
      const count = sql => db.prepare(sql).get().n;
      return send(chatId,
        `Books: ${count("SELECT COUNT(*) n FROM books")}\n` +
        `Pending requests: ${count("SELECT COUNT(*) n FROM requests WHERE status='pending'")}\n` +
        `Security events (24h): ${count("SELECT COUNT(*) n FROM security_events WHERE detected_at > unixepoch()-86400")}`);
    }
    return send(chatId, "❄ Welcome to ICEMAN BOOK HUB.\n/books – see the library", button());
  }

  (async () => {
    let offset = 0;
    for (;;) {
      try {
        const updates = await call("getUpdates",
          { offset, timeout: 30, allowed_updates: ["message"] }, 40000);
        for (const update of updates) {
          offset = update.update_id + 1;
          if (update.message) await handle(update.message);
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
