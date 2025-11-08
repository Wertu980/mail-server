// server.js — MTOS Auth + Wasabi Storage + Realtime (Neon users only)
// - Includes sliding JWT: every authenticated request issues a fresh 30d token
// - Requires: ./socket.js which exports initSocket(server, opts) and notifyUser(userId, event, data)

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { body, validationResult } = require("express-validator");
const { randomUUID } = require("crypto");
const { Pool } = require("pg");
const http = require("http");
const path = require("path");
require("dotenv").config();

const {
  S3Client,
  ListObjectsV2Command,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
} = require("@aws-sdk/client-s3");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

const { initSocket, notifyUser } = require("./socket"); // your realtime logic

// ---- App init ----
const app = express();
app.use(cors());
app.use(express.json());

// ---- Config ----
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const API_KEY = process.env.GLOBAL_API_KEY;

// ---- Validate critical env ----
if (!JWT_SECRET) console.warn("⚠️ JWT_SECRET not set - set in .env");
if (!DATABASE_URL) console.warn("⚠️ DATABASE_URL not set - set in .env");
if (!API_KEY) console.warn("⚠️ GLOBAL_API_KEY not set - set in .env");

// ---- PostgreSQL (Neon) ----
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

// ---- Wasabi S3 client ----
const wasabiEndpoint = (process.env.WASABI_ENDPOINT || "").startsWith("http")
  ? process.env.WASABI_ENDPOINT
  : (process.env.WASABI_ENDPOINT ? `https://${process.env.WASABI_ENDPOINT}` : undefined);

const s3 = new S3Client({
  region: process.env.WASABI_REGION || "ap-northeast-1",
  endpoint: wasabiEndpoint,
  credentials: {
    accessKeyId: process.env.WASABI_ACCESS_KEY_ID,
    secretAccessKey: process.env.WASABI_SECRET_ACCESS_KEY,
  },
});
const BUCKET = process.env.WASABI_BUCKET;

// ---- Constants ----
const BYTES_LIMIT = Number(process.env.USER_BYTES_LIMIT) || 512 * 1024 * 1024; // default 512MB
const CATEGORY_TO_SUBDIR = {
  "media-photo": "Media/Photo/",
  "media-video": "Media/Video/",
  "email": "Email/",
  "apps": "Apps/",
  "other": "Other/",
};

// ---- Helpers ----
function signToken(user) {
  // Accept either { id, email } or a db user row (with id/email)
  const id = user.id || user.sub || user;
  const email = user.email || user.email;
  return jwt.sign({ sub: id, email: email }, JWT_SECRET, { expiresIn: "30d" });
}

function sanitizeEmail(email) {
  return String(email || "").toLowerCase().replace(/[^a-z0-9_.-]/g, "_");
}
function userPrefix(email) {
  return `users/${sanitizeEmail(email)}/`;
}

// ---- S3 helpers ----
async function ensureUserSpace(email) {
  const root = userPrefix(email);
  const subdirs = ["Media/Photo/", "Media/Video/", "Email/", "Apps/", "Other/"];
  try {
    await s3.send(new HeadObjectCommand({ Bucket: BUCKET, Key: root + ".keep" }));
    return;
  } catch {
    // create .keep objects for root and subdirs
    const keys = [root, ...subdirs.map((s) => root + s)].map(p => p + ".keep");
    for (const key of keys) {
      try {
        await s3.send(new PutObjectCommand({
          Bucket: BUCKET,
          Key: key,
          Body: new Uint8Array(0),
          ContentType: "application/octet-stream",
        }));
      } catch (e) {
        console.warn("ensureUserSpace: failed to create", key, e.message);
      }
    }
  }
}

async function getUserUsage(email) {
  const prefix = userPrefix(email);
  let continuationToken = undefined;
  let total = 0;
  do {
    const res = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix, ContinuationToken: continuationToken }));
    if (res.Contents) total += res.Contents.reduce((s, o) => s + (o.Size || 0), 0);
    continuationToken = res.NextContinuationToken;
  } while (continuationToken);
  return total;
}

async function putJsonToS3(key, obj) {
  const body = Buffer.from(JSON.stringify(obj, null, 2), "utf-8");
  await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: body, ContentType: "application/json" }));
}

async function listKeys(prefix) {
  let token = undefined;
  let items = [];
  do {
    const r = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix, ContinuationToken: token }));
    if (r.Contents) items = items.concat(r.Contents);
    token = r.NextContinuationToken;
  } while (token);
  return items;
}

// ---- Middleware: API key + auth (with sliding token) ----
function requireApiKey(req, res, next) {
  const key = req.headers["x-api-key"] || req.headers["X-API-Key"];
  if (!key || key !== API_KEY) return res.status(401).json({ error: "Invalid API key" });
  next();
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing token" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET); // throws if invalid/expired
    // Attach user info to req
    req.user = { sub: decoded.sub, email: decoded.email };

    // Re-issue a refreshed token (30 days) and attach in header
    try {
      const refreshed = signToken({ id: decoded.sub, email: decoded.email });
      // set header — frontends should update token if present
      res.setHeader("x-refreshed-token", refreshed);
    } catch (e) {
      console.warn("authMiddleware: failed to refresh token:", e.message);
    }

    return next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ---- Validators ----
const emailPattern = /^[a-zA-Z0-9]+@mtos-org\.com$/;
const signupRules = [
  body("name").trim().isLength({ min: 2 }),
  body("mobile").matches(/^[0-9]{7,15}$/),
  body("dob").isISO8601(),
  body("country").isLength({ min: 2 }),
  body("email").matches(emailPattern),
  body("password").isLength({ min: 8 }),
];

// ---- Routes ----

// Health
app.get("/v1/health", async (_req, res) => {
  try {
    const r = await pool.query("SELECT NOW()");
    res.json({ ok: true, db_time: r.rows[0].now });
  } catch (e) {
    console.error("health:", e.message);
    res.status(500).json({ error: "DB connection failed" });
  }
});

// Signup
app.post("/v1/auth/signup", requireApiKey, signupRules, async (req, res) => {
  await Promise.all(signupRules.map(rule => rule.run(req)));
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(422).json({ errors: errors.array() });

  const { name, mobile, dob, country, email, password } = req.body;
  try {
    const existing = await pool.query("SELECT id FROM users WHERE email=$1 OR mobile=$2", [email.toLowerCase(), mobile]);
    if (existing.rows.length > 0) return res.status(409).json({ error: "User already exists" });

    const hash = bcrypt.hashSync(password, 12);
    const userId = randomUUID();

    await pool.query(
      `INSERT INTO users (id, name, mobile, dob, country, email, password_hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [userId, name.trim(), mobile, dob, country.trim(), email.toLowerCase(), hash]
    );

    // ensure their Wasabi space exists
    try { await ensureUserSpace(email); } catch (e) { console.warn("ensureUserSpace after signup:", e.message); }

    const token = signToken({ id: userId, email: email.toLowerCase() });
    res.status(201).json({ user: { id: userId, name, email: email.toLowerCase() }, token });
  } catch (e) {
    console.error("signup:", e.message);
    res.status(500).json({ error: "Database insert failed" });
  }
});

// Login
app.post("/v1/auth/login", requireApiKey, async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(422).json({ error: "email and password required" });

  try {
    const r = await pool.query("SELECT * FROM users WHERE email=$1", [email.toLowerCase()]);
    if (r.rows.length === 0) return res.status(401).json({ error: "Invalid email or password" });

    const user = r.rows[0];
    const ok = bcrypt.compareSync(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid email or password" });

    // ensure Wasabi user space exists
    try { await ensureUserSpace(user.email); } catch (e) { console.warn("ensureUserSpace on login:", e.message); }

    const token = signToken({ id: user.id, email: user.email });
    res.json({ user: { id: user.id, name: user.name, email: user.email }, token });
  } catch (e) {
    console.error("login:", e.message);
    res.status(500).json({ error: "Database query failed" });
  }
});

// Me (returns user and also refreshes token via header)
app.get("/v1/auth/me", requireApiKey, authMiddleware, async (req, res) => {
  try {
    const r = await pool.query("SELECT id, name, email, country FROM users WHERE id=$1", [req.user.sub]);
    if (r.rows.length === 0) return res.status(404).json({ error: "User not found" });
    res.json({ user: r.rows[0] });
  } catch (e) {
    console.error("me:", e.message);
    res.status(500).json({ error: "Database read failed" });
  }
});

// Users search for autosuggest
app.get("/v1/users/search", requireApiKey, authMiddleware, async (req, res) => {
  const q = String(req.query.query || "").trim().toLowerCase();
  if (!q) return res.json({ items: [] });
  try {
    const r = await pool.query(
      `SELECT id, name, email
       FROM users
       WHERE (LOWER(email) LIKE $1 OR LOWER(name) LIKE $1)
       ORDER BY email ASC
       LIMIT 10`,
      [`%${q}%`]
    );
    res.json({ items: r.rows });
  } catch (e) {
    console.error("users/search:", e.message);
    res.status(500).json({ error: "search failed" });
  }
});

// ---- Storage endpoints (presign/list/delete/usage) ----
app.get("/v1/storage/usage", requireApiKey, authMiddleware, async (req, res) => {
  try {
    const used = await getUserUsage(req.user.email);
    res.json({ bytesUsed: used, bytesLimit: BYTES_LIMIT });
  } catch (e) {
    console.error("usage:", e.message);
    res.status(500).json({ error: "Usage failed" });
  }
});

app.post("/v1/storage/presign/put", requireApiKey, authMiddleware, async (req, res) => {
  const { filename, size = 0, contentType = "application/octet-stream", category } = req.body || {};
  if (!filename) return res.status(422).json({ error: "filename required" });
  try {
    const used = await getUserUsage(req.user.email);
    if (used + Number(size) > BYTES_LIMIT) {
      const remaining = Math.max(0, BYTES_LIMIT - used);
      return res.status(413).json({
        error: "Storage full (limit reached). Please delete files to free space.",
        used_bytes: used,
        limit_bytes: BYTES_LIMIT,
        remaining_bytes: remaining
      });
    }

    await ensureUserSpace(req.user.email);
    const base = userPrefix(req.user.email);
    const sub = CATEGORY_TO_SUBDIR[category] || "";
    const safe = String(filename).replace(/[^\w.\-]/g, "_");
    const key = `${base}${sub}${Date.now()}_${safe}`;

    const cmd = new PutObjectCommand({ Bucket: BUCKET, Key: key, ContentType: contentType });
    const url = await getSignedUrl(s3, cmd, { expiresIn: 300 }); // 5 minutes
    res.json({ url, key, headers: { "Content-Type": contentType } });
  } catch (e) {
    console.error("presign put:", e.message);
    res.status(500).json({ error: "Presign failed" });
  }
});

app.get("/v1/storage/presign/get", requireApiKey, authMiddleware, async (req, res) => {
  const key = req.query.key;
  if (!key) return res.status(422).json({ error: "key required" });
  if (!key.startsWith(userPrefix(req.user.email))) return res.status(403).json({ error: "Forbidden" });
  try {
    const cmd = new GetObjectCommand({ Bucket: BUCKET, Key: key });
    const url = await getSignedUrl(s3, cmd, { expiresIn: 300 });
    res.json({ url });
  } catch (e) {
    console.error("presign get:", e.message);
    res.status(500).json({ error: "Presign failed" });
  }
});

app.get("/v1/storage/list", requireApiKey, authMiddleware, async (req, res) => {
  try {
    const prefix = userPrefix(req.user.email);
    const r = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix }));
    const items = (r.Contents || [])
      .filter(o => !o.Key.endsWith(".keep"))
      .map(o => ({ key: o.Key, size: o.Size, lastModified: o.LastModified }));
    res.json({ items });
  } catch (e) {
    console.error("storage list:", e.message);
    res.status(500).json({ error: "List failed" });
  }
});

app.delete("/v1/storage/delete", requireApiKey, authMiddleware, async (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(422).json({ error: "key required" });
  if (!key.startsWith(userPrefix(req.user.email))) return res.status(403).json({ error: "Forbidden" });
  try {
    await s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key }));
    res.json({ ok: true });
  } catch (e) {
    console.error("storage delete:", e.message);
    res.status(500).json({ error: "Delete failed" });
  }
});

// ---- Mailing (store JSON messages in Wasabi & notify) ----
// POST /v1/mail/send
// body: { toEmail, subject, body, attachments:[{name,size,type,key}], threadId? }
app.post("/v1/mail/send", requireApiKey, authMiddleware, async (req, res) => {
  const { toEmail, subject, body: bodyText, attachments = [], threadId } = req.body || {};
  if (!toEmail || !subject || !bodyText) return res.status(422).json({ error: "toEmail, subject, body required" });

  try {
    const r = await pool.query("SELECT id, email, name FROM users WHERE lower(email)=$1", [toEmail.toLowerCase()]);
    if (r.rows.length === 0) return res.status(404).json({ error: "recipient not found" });
    const recipient = r.rows[0];

    const tId = threadId || randomUUID();
    const msgId = randomUUID();
    const ts = new Date().toISOString().replace(/[:.]/g, "-");
    const senderEmail = req.user.email;

    const messageDoc = {
      messageId: msgId,
      threadId: tId,
      subject,
      from: senderEmail,
      to: recipient.email,
      body: bodyText,
      attachments,
      createdAt: new Date().toISOString(),
    };

    // store sender copy
    const senderKey = `${userPrefix(senderEmail)}Email/Threads/${tId}/${ts}_${msgId}.json`;
    await putJsonToS3(senderKey, messageDoc);

    // store recipient copy
    const rcptKey = `${userPrefix(recipient.email)}Email/Threads/${tId}/${ts}_${msgId}.json`;
    await putJsonToS3(rcptKey, messageDoc);

    // realtime notifications
    try {
      notifyUser(recipient.id, "mail:new", {
        threadId: tId, messageId: msgId, subject, from: senderEmail, to: recipient.email, createdAt: messageDoc.createdAt,
      });
      notifyUser(req.user.sub, "mail:sent", {
        threadId: tId, messageId: msgId, subject, to: recipient.email, createdAt: messageDoc.createdAt,
      });
    } catch (e) {
      console.warn("notifyUser:", e.message);
    }

    res.status(201).json({ ok: true, threadId: tId, messageId: msgId });
  } catch (e) {
    console.error("mail/send:", e.message);
    res.status(500).json({ error: "send failed" });
  }
});

// GET /v1/mail/thread/:threadId
app.get("/v1/mail/thread/:threadId", requireApiKey, authMiddleware, async (req, res) => {
  const { threadId } = req.params;
  try {
    const prefix = `${userPrefix(req.user.email)}Email/Threads/${threadId}/`;
    const list = await listKeys(prefix);
    if (!list.length) return res.json({ threadId, items: [] });

    const items = list
      .filter(o => (o.Key || "").endsWith(".json"))
      .sort((a, b) => new Date(a.LastModified) - new Date(b.LastModified));

    const withUrls = await Promise.all(items.map(async (o) => {
      const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: BUCKET, Key: o.Key }), { expiresIn: 300 });
      return { key: o.Key, size: o.Size, lastModified: o.LastModified, url };
    }));

    res.json({ threadId, items: withUrls });
  } catch (e) {
    console.error("thread list:", e.message);
    res.status(500).json({ error: "thread failed" });
  }
});

// ---- Start HTTP + Socket.IO ----
const server = http.createServer(app);
initSocket(server, { apiKey: API_KEY, jwtSecret: JWT_SECRET }); // socket.js should set up Socket.IO auth using these

server.listen(PORT, HOST, () => {
  console.log(`✅ MTOS Auth + Wasabi + Realtime running at http://${HOST}:${PORT}`);
  console.log(`📡 API base: /v1  (ensure your frontend uses this)`);
});