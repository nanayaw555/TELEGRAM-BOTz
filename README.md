# ICEMAN BOOK HUB

A responsive digital notebook library with an admin PIN, PDF uploads, optional cover images, a description/Readme, free downloads, and manually reviewed paid requests.

## Requirements
- Node.js 18 or newer
- npm

## Run locally
1. Extract the ZIP.
2. Open a terminal in this folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env`.
5. Edit `.env` and set a strong `ADMIN_PIN`, a long random `SESSION_SECRET`, and your WhatsApp number.
6. Run `npm start`.
7. Visit `http://localhost:3000` for the public website and `http://localhost:3000/admin.html` for the admin dashboard.

## Environment variables
- `ADMIN_PIN`: private admin dashboard PIN. Never publish this value.
- `SESSION_SECRET`: long random session secret.
- `WHATSAPP_NUMBER`: your WhatsApp number in international digits, without `+` (Ghana example: `23355xxxxxxx`). It is shown only as the site's contact destination.
- `CURRENCY`: defaults to GHS.
- `PORT`: defaults to 3000.

## Telegram bot
1. In Telegram, message @BotFather, send `/newbot` and copy the token.
2. Set `TELEGRAM_BOT_TOKEN` in your host's environment variables. Never put it in GitHub.
3. Restart, send `/id` to your bot, and set that number as `TELEGRAM_ADMIN_CHAT_ID`.
4. Set `SITE_URL` to your public `https://` address and restart.

Everyone: `/books`. You only: `/help` lists every admin command (dashboard, security, books, requests, users); send a PDF captioned `Title | Price | Description` to publish (max 20 MB).
When both variables are set, the web admin and security pages are switched off. Remove `TELEGRAM_ADMIN_CHAT_ID` to bring them back.
Run only one copy of the server per bot token.

## How it works
- Upload a PDF notebook, optional JPG/PNG/WEBP cover, description/Readme, and price.
- Price `0` makes the book free; visitors can download it immediately.
- A paid visitor submits their name and WhatsApp number. The request appears in the admin dashboard.
- After you independently confirm payment, click **Already paid**. The app creates a secure download link and opens a WhatsApp chat with a prepared message containing that link. You must press Send in WhatsApp.
- Click **Reject** to reject a pending request.

## Important deployment notes
- Deploy to a Node.js host that supports persistent disk storage. The SQLite database and uploaded files are stored in `data/` and `uploads/`; ephemeral serverless storage will lose them.
- Use HTTPS in production and set `NODE_ENV=production`.
- Configure a persistent volume and back up `data/` and `uploads/`.
- This starter uses a simple PIN login and local SQLite. For a public production launch, add a managed database, persistent object storage, stronger admin authentication, audit logging, and automated backups.
- WhatsApp delivery is not automatic: a normal website cannot silently send PDF attachments to a WhatsApp number. This project opens WhatsApp with a secure download link for the admin to send after approval. Automatic messaging requires an approved WhatsApp Business Platform integration and its setup.
- Do not upload copyrighted books unless you have permission to distribute them.
