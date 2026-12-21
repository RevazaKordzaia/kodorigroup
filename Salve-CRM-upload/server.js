"use strict";
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
const cheerio = require("cheerio");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL is not set"); process.exit(1); }
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: /localhost|127\.0\.0\.1/.test(DATABASE_URL) ? false : { rejectUnauthorized: false },
});
const q = (text, params) => pool.query(text, params);

/* ---------- passwords and sessions ---------- */
const hashPw = (pw, salt = crypto.randomBytes(16).toString("hex")) =>
  `${salt}:${crypto.scryptSync(pw, salt, 64).toString("hex")}`;
const checkPw = (pw, stored) => {
  const [salt, hash] = stored.split(":");
  const h = crypto.scryptSync(pw, salt, 64);
  const b = Buffer.from(hash, "hex");
  return b.length === h.length && crypto.timingSafeEqual(h, b);
};
const parseCookies = (req) => Object.fromEntries((req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))]; }));
const SESSION_DAYS = 14;

async function auth(req, res, next) {
  const sid = parseCookies(req).sid;
  if (sid) {
    const r = await q("SELECT u.id, u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.expires_at>now()", [sid]);
    if (r.rows[0]) { req.user = r.rows[0]; return next(); }
  }
  res.status(401).json({ error: "login required" });
}

/* simple login throttle: 8 failures per 15 min per IP */
const fails = new Map();
const throttled = (ip) => { const a = (fails.get(ip) || []).filter((t) => Date.now() - t < 900000); fails.set(ip, a); return a.length >= 8; };

/* ---------- schema ---------- */
async function migrate() {
  await q(`
  CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, email text UNIQUE NOT NULL, pw text NOT NULL, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS sessions (id text PRIMARY KEY, user_id int REFERENCES users(id) ON DELETE CASCADE, expires_at timestamptz NOT NULL);
  CREATE TABLE IF NOT EXISTS sources (
    id serial PRIMARY KEY, name text NOT NULL, kind text NOT NULL, url text NOT NULL DEFAULT '',
    enabled boolean DEFAULT true, interval_hours int DEFAULT 24, max_pages int DEFAULT 40,
    last_run timestamptz, last_status text, last_added int DEFAULT 0, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS companies (id serial PRIMARY KEY, name text NOT NULL, country text, website text, notes text, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS contacts (id serial PRIMARY KEY, name text NOT NULL, email text, phone text, role text, company_id int REFERENCES companies(id) ON DELETE SET NULL, notes text, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS opportunities (
    id serial PRIMARY KEY, source_id int REFERENCES sources(id) ON DELETE SET NULL, ref text, title text NOT NULL,
    country text, type text, posted date, url text, score int DEFAULT 0, score_hand boolean DEFAULT false,
    status text DEFAULT 'new', company_id int REFERENCES companies(id) ON DELETE SET NULL, contact_id int REFERENCES contacts(id) ON DELETE SET NULL,
    notes text DEFAULT '', first_seen timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now(),
    UNIQUE (source_id, ref));
  CREATE TABLE IF NOT EXISTS tasks (id serial PRIMARY KEY, opportunity_id int REFERENCES opportunities(id) ON DELETE CASCADE, title text NOT NULL, due date, done boolean DEFAULT false, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS notes (id serial PRIMARY KEY, opportunity_id int REFERENCES opportunities(id) ON DELETE CASCADE, body text NOT NULL, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS documents (id serial PRIMARY KEY, opportunity_id int REFERENCES opportunities(id) ON DELETE SET NULL, name text NOT NULL, mime text, size int, data bytea NOT NULL, created_at timestamptz DEFAULT now());
  `);
}

/* ---------- scoring: ease of entry for a newcomer with no product ---------- */
const HAND = { BRTR20261203011: 72, BRFI20261125023: 66, BRSE20261209011: 65, BRSK20261215006: 62, BRES20261210025: 60, BRFI20260911032: 58, BRNL20261029050: 55, BRHU20260917010: 52, BRSI20261208024: 48, BRIT20261028004: 45, BRPL20260806019: 42, BRRS20261028006: 40 };
function typeOf(ref) { return /^BR/.test(ref) ? "B" : /^RDR/.test(ref) ? "R" : /^TR/.test(ref) ? "T" : "B"; }
function scoreOf(ref, title, posted) {
  if (HAND[ref]) return { score: HAND[ref], hand: true };
  const t = typeOf(ref);
  if (t !== "B") return { score: 7, hand: false };
  let s = 40;
  const x = (title || "").toLowerCase();
  if (/(distribut|import|agent|reseller|wholesal|broker|commission|trading|retail|supplier|suppliers)/.test(x)) s += 12;
  if (/(manufactur|produc|contract manufactur|subcontract)/.test(x)) s -= 8;
  if (/(robot|machine|equipment|laser|battery|semiconductor|medical|pharma|certif|organic|patent)/.test(x)) s -= 10;
  if (posted) { const d = (Date.now() - new Date(posted).getTime()) / 864e5; s += d < 30 ? 10 : d < 120 ? 4 : d > 365 ? -25 : d > 240 ? -12 : 0; }
  return { score: Math.max(0, Math.min(64, Math.round(s))), hand: false };
}
const COUNTRY = { AT: "Austria", BE: "Belgium", BG: "Bulgaria", CH: "Switzerland", CL: "Chile", CY: "Cyprus", CZ: "Czechia", DE: "Germany", DK: "Denmark", EE: "Estonia", ES: "Spain", FI: "Finland", FR: "France", GB: "United Kingdom", GR: "Greece", HR: "Croatia", HU: "Hungary", IE: "Ireland", IL: "Israel", IN: "India", IT: "Italy", LT: "Lithuania", LU: "Luxembourg", LV: "Latvia", MD: "Moldova", ME: "Montenegro", MT: "Malta", NL: "Netherlands", NO: "Norway", PL: "Poland", PT: "Portugal", RO: "Romania", RS: "Serbia", SE: "Sweden", SI: "Slovenia", SK: "Slovakia", TR: "Türkiye", UA: "Ukraine", VN: "Vietnam", GE: "Georgia", AM: "Armenia", AZ: "Azerbaijan", US: "United States" };
const REF_RE = /\b((?:BR|TR|RDR)([A-Z]{2})(\d{8})\d{2,3})\b/;

async function upsertOpp(sourceId, o) {
  const sc = scoreOf(o.ref, o.title, o.posted);
  const r = await q(
    `INSERT INTO opportunities (source_id, ref, title, country, type, posted, url, score, score_hand)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
     ON CONFLICT (source_id, ref) DO UPDATE SET title=EXCLUDED.title, url=EXCLUDED.url, updated_at=now()
     RETURNING (xmax = 0) AS inserted`,
    [sourceId, o.ref, o.title, o.country, o.type, o.posted || null, o.url, sc.score, sc.hand]);
  return r.rows[0].inserted;
}

/* ---------- source connectors ---------- */
const UA = "Mozilla/5.0 (compatible; SalveCRM/1.0)";
async function getHtml(url) {
  const r = await fetch(url, { headers: { "user-agent": UA, accept: "text/html" }, redirect: "follow", signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`);
  return r.text();
}

/* EEN: walks the search result pages (?page=N) and reads every result card */
async function runEEN(src) {
  let added = 0, seen = 0;
  const u = new URL(src.url);
  for (let p = 0; p < src.max_pages; p++) {
    u.searchParams.set("page", p);
    const $ = cheerio.load(await getHtml(u.toString()));
    let onPage = 0;
    $("article").each((_, el) => {
      const card = $(el);
      const a = card.find("a[href*='/partnering-opportunities/']").filter((_, x) => !/partnership-contact/.test($(x).attr("href"))).first();
      const m = REF_RE.exec(card.text());
      if (!a.length || !m) return;
      const href = new URL(a.attr("href"), "https://een.ec.europa.eu").toString();
      const ymd = m[3];
      card.__o = { ref: m[1], title: a.text().replace(/\s+/g, " ").trim() || m[1], country: COUNTRY[m[2]] || m[2], type: typeOf(m[1]), posted: `${ymd.slice(0, 4)}-${ymd.slice(4, 6)}-${ymd.slice(6, 8)}`, url: href };
      onPage++; seen++;
      (runEEN._batch ||= []).push(card.__o);
    });
    const batch = runEEN._batch || []; runEEN._batch = [];
    for (const o of batch) if (await upsertOpp(src.id, o)) added++;
    if (!onPage) break;
  }
  if (!seen) throw new Error("No result cards found - page layout may have changed or access was blocked");
  return { seen, added };
}

/* Generic: takes every link on a page whose text looks like a title. Good for tender / listing pages. */
async function runGeneric(src) {
  const $ = cheerio.load(await getHtml(src.url));
  const base = new URL(src.url);
  const items = new Map();
  $("a[href]").each((_, a) => {
    const text = $(a).text().replace(/\s+/g, " ").trim();
    if (text.length < 25 || text.length > 300) return;
    let href; try { href = new URL($(a).attr("href"), base).toString(); } catch { return; }
    if (!/^https?:/.test(href) || href === src.url) return;
    items.set(href, text);
  });
  let added = 0;
  for (const [href, text] of items) {
    const ref = crypto.createHash("sha1").update(href).digest("hex").slice(0, 12);
    const r = await q(
      `INSERT INTO opportunities (source_id, ref, title, country, type, url, score) VALUES ($1,$2,$3,'Georgia','B',$4,30)
       ON CONFLICT (source_id, ref) DO NOTHING RETURNING id`, [src.id, ref, text, href]);
    if (r.rows[0]) added++;
  }
  if (!items.size) throw new Error("No links found on the page");
  return { seen: items.size, added };
}

const RUNNERS = { een: runEEN, generic: runGeneric };
const running = new Set();
async function runSource(id) {
  if (running.has(id)) return;
  running.add(id);
  try {
    const src = (await q("SELECT * FROM sources WHERE id=$1", [id])).rows[0];
    if (!src) return;
    const fn = RUNNERS[src.kind];
    if (!fn) { await q("UPDATE sources SET last_run=now(), last_status=$2 WHERE id=$1", [id, "Manual source - nothing to refresh"]); return; }
    try {
      const r = await fn(src);
      await q("UPDATE sources SET last_run=now(), last_status=$2, last_added=$3 WHERE id=$1", [id, `OK - ${r.seen} found, ${r.added} new`, r.added]);
    } catch (e) {
      await q("UPDATE sources SET last_run=now(), last_status=$2, last_added=0 WHERE id=$1", [id, "Error - " + String(e.message).slice(0, 300)]);
    }
  } finally { running.delete(id); }
}
async function tick() {
  const due = await q("SELECT id FROM sources WHERE enabled AND kind IN ('een','generic') AND (last_run IS NULL OR last_run < now() - (interval_hours || ' hours')::interval)");
  for (const r of due.rows) await runSource(r.id);
}

/* ---------- first-run setup ---------- */
async function bootstrap() {
  await migrate();
  const email = (process.env.OWNER_EMAIL || "").trim().toLowerCase(), pw = process.env.OWNER_PASSWORD || "";
  if (email && pw) {
    const ex = (await q("SELECT id FROM users WHERE email=$1", [email])).rows[0];
    if (!ex) { await q("INSERT INTO users (email, pw) VALUES ($1,$2)", [email, hashPw(pw)]); console.log("Owner account created for", email); }
    else if (process.env.RESET_OWNER_PASSWORD === "1") { await q("UPDATE users SET pw=$2 WHERE email=$1", [email, hashPw(pw)]); console.log("Owner password reset"); }
  }
  if (!(await q("SELECT 1 FROM sources LIMIT 1")).rows[0]) {
    const een = (await q(
      `INSERT INTO sources (name, kind, url, interval_hours) VALUES
       ('Enterprise Europe Network - partnering opportunities','een','https://een.ec.europa.eu/partnering-opportunities?f%5B0%5D=p%3A4294&f%5B1%5D=p%3A4320&f%5B2%5D=p%3A4355&f%5B3%5D=tc%3A3150',24) RETURNING id`)).rows[0].id;
    const lines = fs.readFileSync(path.join(__dirname, "seed", "een.txt"), "utf8").trim().split("\n");
    for (const l of lines) {
      const [sc, t, ref, country, , title, slug] = l.split("|");
      const m = REF_RE.exec(ref); const ymd = m ? m[3] : null;
      await q(`INSERT INTO opportunities (source_id, ref, title, country, type, posted, url, score, score_hand) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`,
        [een, ref, title, country, t, ymd ? `${ymd.slice(0, 4)}-${ymd.slice(4, 6)}-${ymd.slice(6, 8)}` : null, "https://een.ec.europa.eu/partnering-opportunities/" + slug, HAND[ref] || +sc, !!HAND[ref]]);
    }
    console.log("Seeded", lines.length, "EEN opportunities");
  }
}

/* ---------- API ---------- */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
app.use((req, res, next) => {
  res.set({ "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin" });
  if (req.method !== "GET" && req.method !== "HEAD") {
    const o = req.headers.origin; if (o && new URL(o).host !== req.headers.host) return res.status(403).json({ error: "bad origin" });
  }
  next();
});
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: "server error" }); });

app.post("/api/login", wrap(async (req, res) => {
  const ip = req.ip;
  if (throttled(ip)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const { email = "", password = "" } = req.body || {};
  const u = (await q("SELECT * FROM users WHERE email=$1", [String(email).trim().toLowerCase()])).rows[0];
  if (!u || !checkPw(String(password), u.pw)) { (fails.get(ip) || fails.set(ip, []).get(ip)).push(Date.now()); return res.status(401).json({ error: "Wrong email or password" }); }
  const sid = crypto.randomBytes(32).toString("hex");
  await q("INSERT INTO sessions (id, user_id, expires_at) VALUES ($1,$2, now() + ($3 || ' days')::interval)", [sid, u.id, SESSION_DAYS]);
  res.set("Set-Cookie", `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${req.secure ? "; Secure" : ""}`);
  res.json({ email: u.email });
}));
app.post("/api/logout", wrap(async (req, res) => {
  const sid = parseCookies(req).sid; if (sid) await q("DELETE FROM sessions WHERE id=$1", [sid]);
  res.set("Set-Cookie", "sid=; Path=/; Max-Age=0"); res.json({ ok: true });
}));
app.get("/healthz", (_, res) => res.send("ok"));

const api = express.Router();
api.use((req, res, next) => auth(req, res, next).catch((e) => { console.error(e); res.status(500).json({ error: "server error" }); }));
app.use("/api", api);

api.get("/me", (req, res) => res.json(req.user));

/* opportunities */
api.get("/opportunities", wrap(async (req, res) => {
  const r = await q(`SELECT o.id,o.ref,o.title,o.country,o.type,o.posted,o.url,o.score,o.score_hand,o.status,o.company_id,o.contact_id,o.first_seen,
    s.name AS source, c.name AS company,
    (SELECT count(*) FROM tasks t WHERE t.opportunity_id=o.id AND NOT t.done)::int AS open_tasks
    FROM opportunities o LEFT JOIN sources s ON s.id=o.source_id LEFT JOIN companies c ON c.id=o.company_id
    ORDER BY o.score DESC, o.posted DESC NULLS LAST, o.id`);
  res.json(r.rows);
}));
api.get("/opportunities/:id", wrap(async (req, res) => {
  const id = +req.params.id;
  const o = (await q("SELECT o.*, s.name AS source FROM opportunities o LEFT JOIN sources s ON s.id=o.source_id WHERE o.id=$1", [id])).rows[0];
  if (!o) return res.status(404).json({ error: "not found" });
  const [notes, tasks, docs] = await Promise.all([
    q("SELECT id, body, created_at FROM notes WHERE opportunity_id=$1 ORDER BY created_at DESC", [id]),
    q("SELECT id, title, due, done FROM tasks WHERE opportunity_id=$1 ORDER BY done, due NULLS LAST, id", [id]),
    q("SELECT id, name, size, created_at FROM documents WHERE opportunity_id=$1 ORDER BY id DESC", [id]),
  ]);
  res.json({ ...o, noteList: notes.rows, tasks: tasks.rows, documents: docs.rows });
}));
const STATUSES = ["new", "interested", "contacted", "negotiating", "won", "lost", "ignored"];
api.patch("/opportunities/:id", wrap(async (req, res) => {
  const b = req.body || {}, sets = [], vals = [];
  const add = (col, v) => { vals.push(v); sets.push(`${col}=$${vals.length}`); };
  if (b.status !== undefined) { if (!STATUSES.includes(b.status)) return res.status(400).json({ error: "bad status" }); add("status", b.status); }
  if (b.company_id !== undefined) add("company_id", b.company_id || null);
  if (b.contact_id !== undefined) add("contact_id", b.contact_id || null);
  if (b.notes !== undefined) add("notes", String(b.notes));
  if (b.score !== undefined) { add("score", Math.max(0, Math.min(100, +b.score || 0))); add("score_hand", true); }
  if (!sets.length) return res.json({ ok: true });
  vals.push(+req.params.id);
  await q(`UPDATE opportunities SET ${sets.join(",")}, updated_at=now() WHERE id=$${vals.length}`, vals);
  res.json({ ok: true });
}));
api.post("/opportunities", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.title) return res.status(400).json({ error: "title required" });
  let src = (await q("SELECT id FROM sources WHERE kind='manual' LIMIT 1")).rows[0];
  if (!src) src = (await q("INSERT INTO sources (name, kind, enabled) VALUES ('Added by hand','manual',false) RETURNING id")).rows[0];
  const ref = "M" + Date.now();
  const r = await q("INSERT INTO opportunities (source_id, ref, title, country, type, url, score, status) VALUES ($1,$2,$3,$4,'B',$5,$6,'new') RETURNING id",
    [src.id, ref, b.title, b.country || "Georgia", b.url || "", +b.score || 30]);
  res.json({ id: r.rows[0].id });
}));
api.delete("/opportunities/:id", wrap(async (req, res) => { await q("DELETE FROM opportunities WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* notes, tasks */
api.post("/opportunities/:id/notes", wrap(async (req, res) => {
  const body = String((req.body || {}).body || "").trim(); if (!body) return res.status(400).json({ error: "empty" });
  await q("INSERT INTO notes (opportunity_id, body) VALUES ($1,$2)", [+req.params.id, body]); res.json({ ok: true });
}));
api.delete("/notes/:id", wrap(async (req, res) => { await q("DELETE FROM notes WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));
api.get("/tasks", wrap(async (req, res) => {
  res.json((await q(`SELECT t.id,t.title,t.due,t.done,t.opportunity_id,o.title AS opportunity FROM tasks t LEFT JOIN opportunities o ON o.id=t.opportunity_id ORDER BY t.done, t.due NULLS LAST, t.id`)).rows);
}));
api.post("/tasks", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.title) return res.status(400).json({ error: "title required" });
  await q("INSERT INTO tasks (opportunity_id, title, due) VALUES ($1,$2,$3)", [b.opportunity_id || null, b.title, b.due || null]); res.json({ ok: true });
}));
api.patch("/tasks/:id", wrap(async (req, res) => { await q("UPDATE tasks SET done=$2 WHERE id=$1", [+req.params.id, !!(req.body || {}).done]); res.json({ ok: true }); }));
api.delete("/tasks/:id", wrap(async (req, res) => { await q("DELETE FROM tasks WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* companies and contacts */
api.get("/companies", wrap(async (req, res) => res.json((await q("SELECT * FROM companies ORDER BY name")).rows)));
api.post("/companies", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.name) return res.status(400).json({ error: "name required" });
  res.json((await q("INSERT INTO companies (name,country,website,notes) VALUES ($1,$2,$3,$4) RETURNING id", [b.name, b.country || null, b.website || null, b.notes || null])).rows[0]);
}));
api.delete("/companies/:id", wrap(async (req, res) => { await q("DELETE FROM companies WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));
api.get("/contacts", wrap(async (req, res) => res.json((await q("SELECT c.*, co.name AS company FROM contacts c LEFT JOIN companies co ON co.id=c.company_id ORDER BY c.name")).rows)));
api.post("/contacts", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.name) return res.status(400).json({ error: "name required" });
  res.json((await q("INSERT INTO contacts (name,email,phone,role,company_id,notes) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id", [b.name, b.email || null, b.phone || null, b.role || null, b.company_id || null, b.notes || null])).rows[0]);
}));
api.delete("/contacts/:id", wrap(async (req, res) => { await q("DELETE FROM contacts WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* documents: sent as raw bytes, name in ?name= */
api.post("/opportunities/:id/documents", express.raw({ type: "*/*", limit: "15mb" }), wrap(async (req, res) => {
  const name = String(req.query.name || "file").replace(/[^\w.\- ]+/g, "_").slice(0, 120);
  if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: "empty file" });
  await q("INSERT INTO documents (opportunity_id,name,mime,size,data) VALUES ($1,$2,$3,$4,$5)", [+req.params.id, name, req.headers["content-type"] || "application/octet-stream", req.body.length, req.body]);
  res.json({ ok: true });
}));
api.get("/documents/:id", wrap(async (req, res) => {
  const d = (await q("SELECT * FROM documents WHERE id=$1", [+req.params.id])).rows[0];
  if (!d) return res.status(404).end();
  res.set({ "Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="${encodeURIComponent(d.name)}"` }).send(d.data);
}));
api.delete("/documents/:id", wrap(async (req, res) => { await q("DELETE FROM documents WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* integrations */
api.get("/sources", wrap(async (req, res) => {
  res.json((await q(`SELECT s.*, (SELECT count(*) FROM opportunities o WHERE o.source_id=s.id)::int AS total FROM sources s ORDER BY s.id`)).rows.map((s) => ({ ...s, running: running.has(s.id) })));
}));
api.post("/sources", wrap(async (req, res) => {
  const b = req.body || {};
  if (!b.name || !["een", "generic", "manual"].includes(b.kind)) return res.status(400).json({ error: "name and kind (een, generic, manual) required" });
  if (b.kind !== "manual") { try { const u = new URL(b.url); if (!/^https?:$/.test(u.protocol)) throw 0; } catch { return res.status(400).json({ error: "valid http(s) url required" }); } }
  const r = await q("INSERT INTO sources (name,kind,url,interval_hours,enabled) VALUES ($1,$2,$3,$4,$5) RETURNING id", [b.name, b.kind, b.url || "", Math.max(1, +b.interval_hours || 24), b.kind !== "manual"]);
  res.json(r.rows[0]);
}));
api.patch("/sources/:id", wrap(async (req, res) => {
  const b = req.body || {}, sets = [], vals = [];
  const add = (c, v) => { vals.push(v); sets.push(`${c}=$${vals.length}`); };
  if (b.enabled !== undefined) add("enabled", !!b.enabled);
  if (b.interval_hours !== undefined) add("interval_hours", Math.max(1, +b.interval_hours || 24));
  if (b.name) add("name", b.name);
  if (b.url) add("url", b.url);
  if (!sets.length) return res.json({ ok: true });
  vals.push(+req.params.id);
  await q(`UPDATE sources SET ${sets.join(",")} WHERE id=$${vals.length}`, vals); res.json({ ok: true });
}));
api.post("/sources/:id/run", wrap(async (req, res) => { runSource(+req.params.id); res.json({ started: true }); }));
api.delete("/sources/:id", wrap(async (req, res) => { await q("DELETE FROM sources WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

app.use(express.static(path.join(__dirname, "public")));

bootstrap().then(() => {
  app.listen(PORT, () => console.log("CRM listening on", PORT));
  setTimeout(() => tick().catch(console.error), 15000);
  setInterval(() => tick().catch(console.error), 30 * 60 * 1000);
  setInterval(() => q("DELETE FROM sessions WHERE expires_at<now()").catch(() => {}), 3600000);
}).catch((e) => { console.error(e); process.exit(1); });
