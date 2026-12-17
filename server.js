const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const multer = require("multer");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "wishes.json");
const STATS_FILE = path.join(__dirname, "stats.json");

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "telly2026";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    cb(null, Date.now() + "-" + Math.round(Math.random() * 1E9) + path.extname(file.originalname));
  }
});
const upload = multer({ storage, limits: { fileSize: 5 * 1024 * 1024 } });

app.use(express.json());
app.use(cookieParser());

// ---------- LOAD DATA ----------
let wishes = [];
try { if (fs.existsSync(DATA_FILE)) wishes = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch (e) {}

let stats = { linkTaps: 0, giftClicks: 0 };
try { if (fs.existsSync(STATS_FILE)) stats = JSON.parse(fs.readFileSync(STATS_FILE, "utf8")); } catch (e) {}

function saveWishes() { fs.writeFileSync(DATA_FILE, JSON.stringify(wishes, null, 2)); }
function saveStats() { fs.writeFileSync(STATS_FILE, JSON.stringify(stats, null, 2)); }

// ---------- AUTH ----------
function makeToken() {
  const ts = Date.now().toString();
  const hmac = crypto.createHmac("sha256", SESSION_SECRET).update(ts).digest("hex");
  return `${Buffer.from(ts).toString("base64")}.${hmac}`;
}
function verifyToken(token) {
  if (!token) return false;
  const [b64ts, hmac] = token.split(".");
  if (!b64ts || !hmac) return false;
  let ts;
  try { ts = Buffer.from(b64ts, "base64").toString(); } catch { return false; }
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(ts).digest("hex");
  if (hmac !== expected) return false;
  return Date.now() - parseInt(ts, 10) < SESSION_TTL_MS;
}
function requireAdmin(req, res, next) {
  if (verifyToken(req.cookies?.admin_token)) return next();
  res.status(401).json({ error: "Unauthorized" });
}

const adminClients = new Set();

function broadcastAdmin(data) {
  const payload = `data: ${JSON.stringify(data)}\n\n`;
  for (const client of adminClients) client.write(payload);
}

// ==========================================================
// 🟢 PROTECTED ADMIN ROUTES
// ==========================================================

app.get("/admin.html", (req, res) => {
  if (verifyToken(req.cookies?.admin_token)) return res.sendFile(path.join(__dirname, "private", "admin.html"));
  res.redirect("/admin-login.html");
});

app.get("/api/admin/stream", requireAdmin, (req, res) => {
  res.set({
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no"
  });
  res.flushHeaders();

  // Send initial snapshot
  res.write(`data: ${JSON.stringify({ type: "init", stats, wishes })}\n\n`);

  const keepAlive = setInterval(() => res.write(": ping\n\n"), 20000);
  adminClients.add(res);
  req.on("close", () => { clearInterval(keepAlive); adminClients.delete(res); });
});

app.delete("/api/admin/wishes", requireAdmin, (_, res) => {
  wishes = [];
  stats = { linkTaps: 0, giftClicks: 0 };
  saveWishes(); saveStats();
  broadcastAdmin({ type: "reset", stats, wishes: [] });
  res.json({ ok: true });
});

// ==========================================================
// 🔵 PUBLIC TRACKING & WISH ROUTES
// ==========================================================

// 1. Track when someone taps/opens the public link
app.post("/api/track-visit", (req, res) => {
  stats.linkTaps += 1;
  saveStats();
  broadcastAdmin({
    type: "visit",
    totalLinkTaps: stats.linkTaps,
    created_at: new Date().toISOString()
  });
  res.json({ ok: true, totalLinkTaps: stats.linkTaps });
});

// 2. Track when someone taps "Send a Gift"
app.post("/api/track-gift-click", (req, res) => {
  const name = (req.body.name || "Someone").toString().trim().slice(0, 30);
  stats.giftClicks += 1;
  saveStats();
  broadcastAdmin({
    type: "gift_click",
    name,
    totalGiftClicks: stats.giftClicks,
    created_at: new Date().toISOString()
  });
  res.json({ ok: true });
});

// 3. Receive a wish
app.post("/api/wish", upload.single("photo"), (req, res) => {
  const message = (req.body.message || "").toString().trim().slice(0, 500);
  const name = (req.body.name || "Anonymous").toString().trim().slice(0, 30);
  if (!message) return res.status(400).json({ error: "Message required" });

  const wish = {
    id: Date.now() + Math.random(),
    name,
    message,
    photo: req.file ? `/uploads/${req.file.filename}` : null,
    created_at: new Date().toISOString()
  };

  wishes.push(wish);
  saveWishes();
  broadcastAdmin({ type: "wish", wish });
  res.json({ ok: true, wish });
});

app.get("/api/wishes", (_, res) => res.json(wishes));

// ==========================================================
// 🟡 AUTH & STATIC
// ==========================================================

app.post("/api/admin/login", (req, res) => {
  const { password } = req.body || {};
  if (!password || password !== ADMIN_PASSWORD) return res.status(401).json({ error: "Wrong password" });
  res.cookie("admin_token", makeToken(), { httpOnly: true, sameSite: "strict", maxAge: SESSION_TTL_MS });
  res.json({ ok: true });
});

app.post("/api/admin/logout", (req, res) => {
  res.clearCookie("admin_token");
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, "public")));

app.listen(PORT, () => {
  console.log(`🎂 Telly Birthday App running on http://localhost:${PORT}`);
});