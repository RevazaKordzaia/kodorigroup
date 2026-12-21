"use strict";
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
const cheerio = require("cheerio");
const { analyze } = require("./classify");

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
    const r = await q("SELECT u.id, u.email, u.name, u.role, u.pages FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.expires_at>now()", [sha(sid)]);
    if (r.rows[0]) { req.user = r.rows[0]; return next(); }
  }
  res.status(401).json({ error: "login required" });
}

/* simple login throttle: 8 failures per 15 min per IP */
const fails = new Map();
const throttled = (ip) => { const a = (fails.get(ip) || []).filter((t) => Date.now() - t < 900000); fails.set(ip, a); return a.length >= 8; };

const tries = (key) => (fails.get(key) || fails.set(key, []).get(key));
const locked = (key, max) => { const a = tries(key).filter((t) => Date.now() - t < 900000); fails.set(key, a); return a.length >= max; };
// compared against when the email is unknown, so both cases take the same time
const NO_USER = hashPw(crypto.randomBytes(16).toString("hex"));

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
  ALTER TABLE users ADD COLUMN IF NOT EXISTS name text;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'member';
  ALTER TABLE sources ADD COLUMN IF NOT EXISTS section text NOT NULL DEFAULT 'needs';
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS section text NOT NULL DEFAULT 'needs';
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS owner_id int REFERENCES users(id) ON DELETE SET NULL;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS sector text;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS deal_type text;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS summary text;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS funder text;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS amount text;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS deadline date;
  ALTER TABLE notes ADD COLUMN IF NOT EXISTS user_id int REFERENCES users(id) ON DELETE SET NULL;
  ALTER TABLE tasks ADD COLUMN IF NOT EXISTS user_id int REFERENCES users(id) ON DELETE SET NULL;
  ALTER TABLE tasks ADD COLUMN IF NOT EXISTS plan boolean NOT NULL DEFAULT false;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS details jsonb;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS parts jsonb;
  CREATE TABLE IF NOT EXISTS invites (id serial PRIMARY KEY, token_hash text UNIQUE NOT NULL, email text NOT NULL, role text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz DEFAULT now());
  CREATE TABLE IF NOT EXISTS meta (key text PRIMARY KEY, value text);
  ALTER TABLE invites ADD COLUMN IF NOT EXISTS pages text[];
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS follow_up date;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS deal_value numeric;
  ALTER TABLE opportunities ADD COLUMN IF NOT EXISTS deal_currency text;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS pages text[];
  CREATE TABLE IF NOT EXISTS venues (id serial PRIMARY KEY, name text NOT NULL, district text, address text, contact text, phone text, product text, stage text NOT NULL DEFAULT 'to visit', next_date date, notes text, created_at timestamptz DEFAULT now());
  ALTER TABLE venues ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'bar';
  CREATE TABLE IF NOT EXISTS harale_items (id serial PRIMARY KEY, tab text NOT NULL, title text, body text, status text, on_date date, cost numeric, place text, result text, link text, user_id int REFERENCES users(id) ON DELETE SET NULL, created_at timestamptz DEFAULT now());
  ALTER TABLE venues ADD COLUMN IF NOT EXISTS assignee_id int REFERENCES users(id) ON DELETE SET NULL;
  ALTER TABLE harale_items ADD COLUMN IF NOT EXISTS assignee_id int REFERENCES users(id) ON DELETE SET NULL;
  CREATE TABLE IF NOT EXISTS harale_comments (id serial PRIMARY KEY, venue_id int REFERENCES venues(id) ON DELETE CASCADE, item_id int REFERENCES harale_items(id) ON DELETE CASCADE, user_id int REFERENCES users(id) ON DELETE SET NULL, body text NOT NULL, created_at timestamptz DEFAULT now());
  `);
}

/* ---------- scoring: ease of entry for a newcomer with no product ---------- */
const HAND = { BRTR20261203011: 72, BRFI20261125023: 66, BRSE20261209011: 65, BRSK20261215006: 62, BRES20261210025: 60, BRFI20260911032: 58, BRNL20261029050: 55, BRHU20260917010: 52, BRSI20261208024: 48, BRIT20261028004: 45, BRPL20260806019: 42, BRRS20261028006: 40 };
function typeOf(ref) { return /^BR/.test(ref) ? "B" : /^RDR/.test(ref) ? "R" : /^TR/.test(ref) ? "T" : "B"; }
const COUNTRY = { AT: "Austria", BE: "Belgium", BG: "Bulgaria", CH: "Switzerland", CL: "Chile", CY: "Cyprus", CZ: "Czechia", DE: "Germany", DK: "Denmark", EE: "Estonia", ES: "Spain", FI: "Finland", FR: "France", GB: "United Kingdom", GR: "Greece", HR: "Croatia", HU: "Hungary", IE: "Ireland", IL: "Israel", IN: "India", IT: "Italy", LT: "Lithuania", LU: "Luxembourg", LV: "Latvia", MD: "Moldova", ME: "Montenegro", MT: "Malta", NL: "Netherlands", NO: "Norway", PL: "Poland", PT: "Portugal", RO: "Romania", RS: "Serbia", SE: "Sweden", SI: "Slovenia", SK: "Slovakia", TR: "Türkiye", UA: "Ukraine", VN: "Vietnam", GE: "Georgia", AM: "Armenia", AZ: "Azerbaijan", US: "United States" };
const REF_RE = /\b((?:BR|TR|RDR)([A-Z]{2})(\d{8})\d{2,3})\b/;

function dealOf(title) {
  const x = (title || "").toLowerCase();
  if (/franchis|ფრანჩაიზ/.test(x)) return "Franchise";
  if (/invest|ინვესტ/.test(x)) return "Investment";
  if (/(seek|look(ing)? for|need)[a-z\- ]*(supplier|manufacturer|producer)|(მწარმოებელ|მომწოდებ)[^ ]* +(სჭირდება|ეძებ)/.test(x)) return "Supply";
  if (/distribut|დისტრიბუ/.test(x)) return "Distribution";
  if (/agent|broker|commission|აგენტ/.test(x)) return "Agency";
  if (/supplier|seeks .*suppl|მომწოდებ|მწარმოებ|მყიდველ/.test(x)) return "Supply";
  return "Partnership";
}

async function upsertOpp(sourceId, o, section = "needs") {
  const c = analyze(o), hand = HAND[o.ref];
  const r = await q(
    `INSERT INTO opportunities (source_id, ref, title, country, type, posted, url, score, score_hand, section, deal_type, parts)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
     ON CONFLICT (source_id, ref) DO UPDATE SET title=EXCLUDED.title, url=EXCLUDED.url, updated_at=now()
     RETURNING (xmax = 0) AS inserted`,
    [sourceId, o.ref, o.title, o.country, o.type, o.posted || null, o.url, hand || c.score, !!hand, section === "needs" ? c.section : section, c.deal, JSON.stringify(c.parts)]);
  return r.rows[0].inserted;
}

/* ---------- source connectors ---------- */
const UA = "Mozilla/5.0 (compatible; KodorigroupCRM/2.0)";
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
    for (const o of batch) if (await upsertOpp(src.id, o, src.section)) added++;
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
      `INSERT INTO opportunities (source_id, ref, title, country, type, url, score, section, deal_type) VALUES ($1,$2,$3,'Georgia','B',$4,$5,$6,$7)
       ON CONFLICT (source_id, ref) DO NOTHING RETURNING id`, [src.id, ref, text, href, UNSCORED.includes(src.section) ? 0 : 30, src.section, src.section === "grants" ? "Grant" : src.section === "future" ? "Business idea" : dealOf(text)]);
    if (r.rows[0]) added++;
  }
  if (!items.size) throw new Error("No links found on the page");
  return { seen: items.size, added };
}

/* ideas.dk.ge: the sitemap lists every article; each new one is read from its own page */
const GEO_COUNTRIES = [["პოლონ","Poland"],["ავსტრიულ","Austria"],["ავსტრიის","Austria"],["ავსტრალი","Australia"],["გერმან","Germany"],["იტალი","Italy"],["ფრანგ","France"],["საფრანგეთ","France"],["ესპან","Spain"],["ბრიტან","United Kingdom"],["ამერიკ","United States"],["აშშ","United States"],["კანად","Canada"],["თურქ","Türkiye"],["ჩინ","China"],["იაპონ","Japan"],["კორე","Korea"],["ინდო","India"],["შვედ","Sweden"],["დანი","Denmark"],["ნორვეგ","Norway"],["ფინ","Finland"],["ჰოლანდ","Netherlands"],["ნიდერლანდ","Netherlands"],["ბელგი","Belgium"],["შვეიცარ","Switzerland"],["ჩეხ","Czechia"],["სლოვაკ","Slovakia"],["სლოვენ","Slovenia"],["ლიტვ","Lithuania"],["ლატვი","Latvia"],["ესტონ","Estonia"],["რუმინ","Romania"],["ბულგარ","Bulgaria"],["ბერძნ","Greece"],["პორტუგალ","Portugal"],["ისრაელ","Israel"],["უნგრ","Hungary"],["ხორვატ","Croatia"],["სერბ","Serbia"],["უკრაინ","Ukraine"],["სომხ","Armenia"],["აზერბაიჯან","Azerbaijan"],["ემირატ","UAE"],["დუბაი","UAE"],["საუდ","Saudi Arabia"],["ყაზახ","Kazakhstan"],["უზბეკ","Uzbekistan"],["ირლანდი","Ireland"],["ბრაზილ","Brazil"],["მექსიკ","Mexico"],["ტაილანდ","Thailand"],["ვიეტნამ","Vietnam"],["სინგაპურ","Singapore"]];
const geoCountry = (title) => { const hit = GEO_COUNTRIES.find(([k]) => new RegExp("(^|[\\s„“\"(-])" + k).test(title)); return hit ? hit[1] : ""; };
function parseIdea(html) {
  const $ = cheerio.load(html);
  let art = null;
  $('script[type="application/ld+json"]').each((_, el) => {
    try { for (const n of JSON.parse($(el).text())["@graph"] || []) if (/Article/.test(n["@type"])) art = n; } catch {}
  });
  const meta = (p) => $(`meta[property="${p}"], meta[name="${p}"]`).attr("content");
  const title = (art?.headline || meta("og:title") || $("h1").first().text() || "").replace(/\s+/g, " ").trim();
  return { title, summary: art?.description || meta("description") || "", sector: art?.articleSection || meta("article:section") || "", posted: (art?.datePublished || meta("article:published_time") || "").slice(0, 10) };
}
async function runIdeas(src) {
  const root = new URL(src.url);
  const map = await getHtml(new URL("/sitemap.xml", root).toString());
  const links = [...map.matchAll(/<loc>\s*([^<\s]+\/news\/[^<\s]+)\s*<\/loc>/g)].map((m) => m[1]).filter((u) => new URL(u).host === root.host);
  if (!links.length) throw new Error("No articles found in the site map");
  const have = new Set((await q("SELECT ref FROM opportunities WHERE source_id=$1", [src.id])).rows.map((r) => r.ref));
  let added = 0, failed = 0;
  for (const url of links) {
    const ref = url.split("/news/")[1].replace(/\/$/, "").slice(0, 120);
    if (have.has(ref) || added >= 250) continue;
    try {
      const a = parseIdea(await getHtml(url));
      if (!a.title) { failed++; continue; }
      const c = analyze({ ref, title: a.title, summary: a.summary, url, posted: a.posted, country: geoCountry(a.title) });
      const r = await q(`INSERT INTO opportunities (source_id, ref, title, country, type, posted, url, score, section, sector, deal_type, summary, parts)
        VALUES ($1,$2,$3,$4,'B',$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (source_id, ref) DO NOTHING RETURNING id`,
        [src.id, ref, a.title, geoCountry(a.title), a.posted || null, url, c.score, c.section, a.sector, c.deal, a.summary, JSON.stringify(c.parts)]);
      if (r.rows[0]) added++;
    } catch { failed++; }
  }
  if (failed && !added) throw new Error(`Could not read ${failed} article(s)`);
  return { seen: links.length, added };
}

/* public tenders. Score = 30, +10 buyer in Georgia, +10 goods / -10 works, +6 if more than 14 days left */
const tenderScore = (country, kind, deadline) => Math.min(64, 30 + (country === "Georgia" ? 10 : 0) + (kind === "Goods" ? 10 : kind === "Works" ? -10 : 0) + (deadline && (new Date(deadline) - Date.now()) / 864e5 > 14 ? 6 : 0));
async function getJson(url, options = {}) {
  const r = await fetch(url, { ...options, headers: { "user-agent": UA, accept: "application/json", ...options.headers }, signal: AbortSignal.timeout(60000) });
  if (!r.ok) throw new Error(`HTTP ${r.status} from ${new URL(url).host}`);
  return r.json();
}
async function saveTender(src, t) {
  const r = await q(`INSERT INTO opportunities (source_id, ref, title, country, type, posted, url, score, section, sector, deal_type, deadline, summary, details)
    VALUES ($1,$2,$3,$4,'B',$5,$6,$7,'tenders',$8,'Tender',$9,$10,$11)
    ON CONFLICT (source_id, ref) DO UPDATE SET deadline=EXCLUDED.deadline, updated_at=now() RETURNING (xmax = 0) AS inserted`,
    [src.id, t.ref, t.title.slice(0, 300), t.country, t.posted, t.url, tenderScore(t.country, t.kind, t.deadline), t.kind, t.deadline, t.summary, t.details ? JSON.stringify(t.details) : null]);
  return r.rows[0].inserted;
}
const WB_KIND = { GO: "Goods", CW: "Works", CS: "Consulting", NC: "Services" };
const WB_NEAR = ["Georgia", "Armenia", "Azerbaijan", "Turkiye", "Russian Federation", "Kazakhstan", "Uzbekistan"];
const isoDay = (d) => { const x = new Date(d); return isNaN(x) ? null : x.toISOString().slice(0, 10); };
/* World Bank: every open goods tender worldwide, and every kind in the South Caucasus */
async function runWorldBank(src) {
  const base = "https://search.worldbank.org/api/v2/procnotices?format=json&srt=noticedate&order=desc";
  const pages = [await getJson(base + "&rows=300&project_ctry_name_exact=" + encodeURIComponent(WB_NEAR.join("^")))];
  for (let os = 0; os < 1500; os += 500) pages.push(await getJson(`${base}&rows=500&os=${os}`));
  const today = isoDay(Date.now()), items = new Map();
  for (const n of pages.flatMap((p) => Object.values(p.procnotices || {}))) {
    const deadline = isoDay(n.submission_deadline_date), kind = WB_KIND[n.procurement_group] || "Services";
    if (!n.id || !n.bid_description || n.notice_type === "Contract Award" || !deadline || deadline < today) continue;
    if (!WB_NEAR.includes(n.project_ctry_name) && kind !== "Goods") continue;
    const text = cheerio.load(String(n.notice_text || "").replace(/<(br|\/p|\/div|\/h\d|\/li)[^>]*>/gi, "$&\n")).text().replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n\n").trim();
    items.set(n.id, { ref: n.id, title: n.bid_description.replace(/\s+/g, " ").trim(), country: n.project_ctry_name || "", kind, deadline, posted: isoDay(n.noticedate),
      url: "https://projects.worldbank.org/en/projects-operations/procurement-detail/" + encodeURIComponent(n.id),
      summary: [n.notice_type, n.project_name].filter(Boolean).join(" · "), details: text ? { "Full Description": text.slice(0, 2500) } : null });
  }
  let added = 0;
  for (const t of items.values()) if (await saveTender(src, t)) added++;
  return { seen: items.size, added };
}
/* TED (EU tenders): open contract notices delivered in Georgia, Armenia or Azerbaijan */
const TED_COUNTRY = { GEO: "Georgia", ARM: "Armenia", AZE: "Azerbaijan", TUR: "Türkiye" };
const TED_KIND = { supplies: "Goods", works: "Works", services: "Services" };
const anyLang = (v) => [].concat((v && (v.eng || v.kat || Object.values(v)[0])) || [])[0] || "";
async function runTED(src) {
  const since = new Date(Date.now() - 120 * 864e5).toISOString().slice(0, 10).replace(/-/g, "");
  const j = await getJson("https://api.ted.europa.eu/v3/notices/search", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ query: `place-of-performance IN (GEO ARM AZE TUR) AND publication-date >= ${since} SORT BY publication-date DESC`,
      fields: ["publication-number", "notice-title", "buyer-name", "publication-date", "deadline-receipt-tender-date-lot", "notice-type", "contract-nature", "place-of-performance"], limit: 100, scope: "ACTIVE" }) });
  const today = isoDay(Date.now());
  let seen = 0, added = 0;
  for (const n of j.notices || []) {
    const places = [].concat(n["place-of-performance"] || []), near = Object.keys(TED_COUNTRY).find((c) => places.includes(c));
    const id = n["publication-number"], title = anyLang(n["notice-title"]);
    const deadline = [].concat(n["deadline-receipt-tender-date-lot"] || []).map((d) => String(d).slice(0, 10)).sort().pop() || null;
    /* skip results, and notices covering dozens of countries */
    if (!id || !title || !near || places.length > 10 || !/^(cn|pin)/.test(n["notice-type"] || "") || (deadline && deadline < today)) continue;
    seen++;
    if (await saveTender(src, { ref: id, title, country: TED_COUNTRY[near], kind: TED_KIND[[].concat(n["contract-nature"] || [])[0]] || "Services", deadline,
      posted: String(n["publication-date"] || "").slice(0, 10) || null, url: `https://ted.europa.eu/en/notice/-/detail/${encodeURIComponent(id)}`, summary: anyLang(n["buyer-name"]) })) added++;
  }
  return { seen, added };
}

const RUNNERS = { een: runEEN, generic: runGeneric, ideas: runIdeas, worldbank: runWorldBank, ted: runTED };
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
  const due = await q("SELECT id FROM sources WHERE enabled AND kind IN ('een','generic','ideas','worldbank','ted') AND (last_run IS NULL OR last_run < now() - (interval_hours || ' hours')::interval)");
  for (const r of due.rows) await runSource(r.id);
  await weeklyAlert().catch((e) => console.error("alert:", e.message));
}

/* ---------- Telegram alerts: off until both variables are set in Render ---------- */
const tgReady = () => !!(process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_CHAT_ID);
async function alertText() {
  const fresh = (await q(`SELECT title, country, score FROM opportunities WHERE section IN ('needs','offers','tenders') AND status='new' AND score>=50
    AND first_seen > now() - interval '7 days' AND (deadline IS NULL OR deadline >= current_date) ORDER BY score DESC, id DESC LIMIT 8`)).rows;
  const due = (await q("SELECT count(*)::int AS n FROM opportunities WHERE follow_up <= current_date AND status NOT IN ('won','lost','ignored')")).rows[0].n;
  return ["KODORIGROUP weekly", fresh.length ? "New good cards this week:" : "No new good cards this week.",
    ...fresh.map((o) => `${o.score} - ${o.country || "?"}: ${o.title.slice(0, 140)}`), `People to contact today: ${due}`, `Harale places to contact today: ${(await q("SELECT count(*)::int AS n FROM venues WHERE next_date <= current_date AND stage <> 'no'")).rows[0].n}`, process.env.RENDER_EXTERNAL_URL || ""].join("\n").trim();
}
async function sendTelegram(text) {
  /* the address holds the secret token, so errors must never include it */
  let r;
  try {
    r = await fetch(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: process.env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true }), signal: AbortSignal.timeout(20000) });
  } catch { throw new Error("Could not reach Telegram"); }
  if (!r.ok) throw new Error("Telegram refused the message (" + r.status + "). Check the two values in Render.");
}
async function weeklyAlert() {
  if (!tgReady()) return;
  const last = (await q("SELECT value FROM meta WHERE key='last_alert'")).rows[0];
  if (last && Date.now() - Number(last.value) < 6.5 * 864e5) return;
  await sendTelegram(await alertText());
  await q("INSERT INTO meta (key, value) VALUES ('last_alert', $1) ON CONFLICT (key) DO UPDATE SET value=$1", [String(Date.now())]);
}

/* ---------- first-run setup ---------- */
async function bootstrap() {
  await migrate();
  const email = (process.env.OWNER_EMAIL || "").trim().toLowerCase(), pw = process.env.OWNER_PASSWORD || "";
  if (email && pw) {
    const ex = (await q("SELECT id FROM users WHERE email=$1", [email])).rows[0];
    if (!ex) { await q("INSERT INTO users (email, pw, role) VALUES ($1,$2,'owner')", [email, hashPw(pw)]); console.log("Owner account created for", email); }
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
  await upgrade(email);
}

const FUTURE_IDEAS = [
  ["Seed oil brand (sunflower, later corn)", "Georgia imported 40,147 t of sunflower oil worth $60.4M in January-November 2025, mostly from Russia. Start small: unrefined, cold-pressed Georgian sunflower oil. Main risks: getting enough seeds all year and competing with cheap imports. First: photograph supermarket shelves, note every brand and price, then get quotes from producers."],
  ["Industrial bread bakery", "A factory bakery supplying shops and cafes. It is a big market with strong players: the leader, Ipkli, reported 98 million GEL revenue in 2024. The Georgian Bakers Association put flour at about 58-60 GEL a bag in January 2026. Main risks: thin profit, bread goes stale fast and needs daily delivery. First: ask shops and cafes what they buy, what they pay and what is missing."],
];
const WORLD_GRANTS = [
  ["EIC Accelerator (Horizon Europe)", "European Innovation Council", "Grant below EUR 2.5 million, plus optional investment", "2027-01-20", "https://eic.ec.europa.eu/eic-funding-opportunities/eic-accelerator_en", "For innovative SMEs, including from countries associated to Horizon Europe such as Georgia. Very competitive deep-tech funding. Send the short proposal first; 20 January is a full-proposal date."],
  ["EIC Pre-Accelerator (Horizon Europe)", "European Innovation Council", "EUR 500,000 to 1 million", "2027-11-18", "https://eic.ec.europa.eu/eic-frequently-asked-questions/faqs-eic-pre-accelerator_en", "For deep-tech SMEs in widening countries, which have included Georgia. The 2027 call is announced to open in May. Check the official rules when it opens."],
  ["South Summit Startup Competition 2027", "South Summit, Madrid", "Competition: access to investors, not a cash grant", "2027-01-31", "https://www.southsummit.io/en/content/startup-competition", "Open to incorporated startups from any country in its 10 verticals. Free to apply; travel is not covered."],
  ["Entrepreneurship World Cup", "Global Entrepreneurship Network and Monsha'at", "Cash prizes, no equity", "2027-05-31", "https://entrepreneurshipworldcup.com/faq/", "Global competition for startups under 10 years old. Finals in Riyadh in November 2027."],
];
const GITA_URL = "https://grants.gov.ge/en/Grants?call=271";
const GITA_NOTE = "Second-batch applications through the accelerators have closed (Startupbootcamp 27 November, Plug and Play 11 December 2026). Watch for the next batch.";
const GRANTS = [
  ["GITA Innovative Startup Acceleration Program", "GITA", "GEL 50,000 / 150,000 (later stages)", "2026-12-11", GITA_URL, GITA_NOTE],
  ["GITA regional innovation grants", "GITA", "Up to GEL 25,000", null, "https://cu.edu.ge/en/innovation-and-enterpreneurship-center/ongoing-projects-ie-center/ongoing/gita-regional-pre-acceleration-program", "Regional grant competition linked to a pre-acceleration program, outside Tbilisi."],
  ["EU4Business support for Georgian SMEs", "European Union", "Varies", null, "https://eu4georgia.eu/?p=76066", "Overview of EU-backed loans, advice and programmes for small businesses."],
  ["EBRD Advice for Small Businesses", "EBRD / EU", "Subsidised consultancy", null, "https://euneighbourseast.eu/news/explainers/ten-ways-to-boost-your-business-in-georgia/", "Consultancy support rather than a cash grant."],
  ["Grant call for Georgian service-sector SMEs (exports to Europe)", "UNDP / EU", "See the call", null, "https://euneighbourseast.eu/opportunities/grant-call-for-georgian-service-sector-smes/", "The call named 28 July as its deadline and is probably closed."],
  ["ENPARD rural non-farm business grants", "EU / UNDP / Rural Development Agency", "Matching grant", null, "https://www.undp.org/node/95731", "This call dates from 2021 and is probably closed. Watch for new rounds."],
];
const once = async (key, fn) => {
  if ((await q("SELECT 1 FROM meta WHERE key=$1", [key])).rows[0]) return;
  await fn(); await q("INSERT INTO meta (key, value) VALUES ($1, now()::text) ON CONFLICT DO NOTHING", [key]);
};
async function upgrade(ownerEmail) {
  if (!(await q("SELECT 1 FROM users WHERE role='owner'")).rows[0])
    await q("UPDATE users SET role='owner' WHERE id = COALESCE((SELECT id FROM users WHERE email=$1), (SELECT min(id) FROM users))", [ownerEmail]);
  await once("deal_types", async () => {
    for (const o of (await q("SELECT id, title FROM opportunities WHERE deal_type IS NULL")).rows)
      await q("UPDATE opportunities SET deal_type=$2 WHERE id=$1", [o.id, dealOf(o.title)]);
  });
  await once("ideas_source", async () => {
    if (!(await q("SELECT 1 FROM sources WHERE kind='ideas'")).rows[0])
      await q("INSERT INTO sources (name, kind, url, interval_hours) VALUES ('ideas.dk.ge - Kenchadze business ideas','ideas','https://ideas.dk.ge/',12)");
  });
  await once("classify_v2", async () => {
    const rows = (await q("SELECT id, ref, title, summary, url, country, posted::text AS posted, score, score_hand FROM opportunities WHERE section IN ('needs','offers') AND (url LIKE 'https://ideas.dk.ge/%' OR url LIKE 'https://een.ec.europa.eu/%') AND ref ~ '^(BR|TR|RDR|[^M])'")).rows;
    for (const o of rows) {
      const c = analyze(o);
      await q("UPDATE opportunities SET section=$2, deal_type=$3, score=$4, parts=$5 WHERE id=$1", [o.id, c.section, c.deal, o.score_hand ? o.score : c.score, JSON.stringify(c.parts)]);
    }
    console.log("Re-sorted", rows.length, "cards");
  });
  await once("tender_sources", async () => {
    await q(`INSERT INTO sources (name, kind, url, interval_hours, section) VALUES
      ('World Bank tenders','worldbank','https://projects.worldbank.org/en/projects-operations/procurement',12,'tenders'),
      ('TED - EU tenders for Georgia and neighbours','ted','https://ted.europa.eu/',12,'tenders')`);
  });
  await once("near_countries", async () => { await q("UPDATE sources SET last_run=NULL WHERE kind IN ('worldbank','ted')"); });
  await once("future_ideas", async () => {
    const sid = (await q("INSERT INTO sources (name, kind, enabled, section) VALUES ('Our business ideas','manual',false,'future') RETURNING id")).rows[0].id;
    let n = 0;
    for (const [title, summary] of FUTURE_IDEAS)
      await q(`INSERT INTO opportunities (source_id, ref, title, country, type, url, score, section, deal_type, summary)
        VALUES ($1,$2,$3,'Georgia','B','',0,'future','Business idea',$4) ON CONFLICT DO NOTHING`, [sid, "F" + ++n, title, summary]);
  });
  await once("grants_world", async () => {
    let sid = (await q("SELECT id FROM sources WHERE section='grants' AND kind='manual' ORDER BY id LIMIT 1")).rows[0]?.id;
    if (!sid) sid = (await q("INSERT INTO sources (name, kind, enabled, section) VALUES ('Grant programmes (starter list)','manual',false,'grants') RETURNING id")).rows[0].id;
    let n = 0;
    for (const [title, funder, amount, deadline, url, summary] of WORLD_GRANTS)
      await q(`INSERT INTO opportunities (source_id, ref, title, country, type, url, score, section, deal_type, funder, amount, deadline, summary)
        VALUES ($1,$2,$3,'Worldwide','B',$4,0,'grants','Grant',$5,$6,$7,$8) ON CONFLICT DO NOTHING`, [sid, "W" + ++n, title, url, funder, amount, deadline, summary]);
  });
  await once("gita_link", async () => {
    await q(`UPDATE opportunities SET url=$1, summary=$2, deadline='2026-12-11', updated_at=now()
      WHERE url='https://gita.gov.ge/en/programs/innovative-startup-acceleration-program-ELHEpPuv9'`, [GITA_URL, GITA_NOTE]);
  });
  await once("grants_seed", async () => {
    const sid = (await q("INSERT INTO sources (name, kind, enabled, section) VALUES ('Grant programmes (starter list)','manual',false,'grants') RETURNING id")).rows[0].id;
    let n = 0;
    for (const [title, funder, amount, deadline, url, summary] of GRANTS)
      await q(`INSERT INTO opportunities (source_id, ref, title, country, type, url, score, section, deal_type, funder, amount, deadline, summary)
        VALUES ($1,$2,$3,'Georgia','B',$4,0,'grants','Grant',$5,$6,$7,$8)`, [sid, "G" + ++n, title, url, funder, amount, deadline, summary]);
  });
}

/* ---------- API ---------- */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
// only the scripts written inside our own pages may run
const SCRIPTS = ["index.html", "install.html"].flatMap((f) => [...fs.readFileSync(path.join(__dirname, "public", f), "utf8").replace(/\r\n/g, "\n").matchAll(/<script>([\s\S]*?)<\/script>/g)]
  .map((m) => `'sha256-${crypto.createHash("sha256").update(m[1]).digest("base64")}'`));
const CSP = `default-src 'self'; script-src ${SCRIPTS.join(" ")}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`;
const host = (o) => { try { return new URL(o).host; } catch { return null; } };
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({ "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin", "Content-Security-Policy": CSP,
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()", "Cross-Origin-Opener-Policy": "same-origin" });
  if (req.secure) res.set("Strict-Transport-Security", "max-age=31536000");
  if (req.path.startsWith("/api")) res.set("Cache-Control", "no-store");
  if (req.method !== "GET" && req.method !== "HEAD" && !req.path.startsWith("/mcp")) {
    const o = req.headers.origin; if (o && host(o) !== req.headers.host) return res.status(403).json({ error: "bad origin" });
  }
  next();
});
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: "server error" }); });

app.post("/api/login", wrap(async (req, res) => {
  const ip = req.ip;
  if (throttled(ip)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const { email = "", password = "" } = req.body || {};
  const who = "acct:" + String(email).trim().toLowerCase().slice(0, 200);
  if (locked(who, 15)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const u = (await q("SELECT * FROM users WHERE email=$1", [String(email).trim().toLowerCase()])).rows[0];
  const good = checkPw(String(password), u ? u.pw : NO_USER);
  if (!u || !good) { tries(ip).push(Date.now()); tries(who).push(Date.now()); return res.status(401).json({ error: "Wrong email or password" }); }
  const sid = crypto.randomBytes(32).toString("hex");
  await q("INSERT INTO sessions (id, user_id, expires_at) VALUES ($1,$2, now() + ($3 || ' days')::interval)", [sha(sid), u.id, SESSION_DAYS]);
  res.set("Set-Cookie", `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${req.secure ? "; Secure" : ""}`);
  res.json({ email: u.email });
}));
app.post("/api/logout", wrap(async (req, res) => {
  const sid = parseCookies(req).sid; if (sid) await q("DELETE FROM sessions WHERE id=$1", [sha(sid)]);
  res.set("Set-Cookie", "sid=; Path=/; Max-Age=0"); res.json({ ok: true });
}));
app.get("/healthz", (_, res) => res.send("ok"));

const sha = (t) => crypto.createHash("sha256").update(t).digest("hex");
app.post("/api/invite/accept", wrap(async (req, res) => {
  if (throttled(req.ip)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const { token = "", name = "", password = "" } = req.body || {};
  if (String(password).length < 10) return res.status(400).json({ error: "Password needs at least 10 characters" });
  const bad = () => { (fails.get(req.ip) || fails.set(req.ip, []).get(req.ip)).push(Date.now()); return res.status(400).json({ error: "This invite link is used or expired" }); };
  const open = (await q("SELECT email FROM invites WHERE token_hash=$1 AND expires_at>now()", [sha(String(token))])).rows[0];
  if (!open) return bad();
  // check the email before the link is used up, so a typing mistake can be fixed
  const email = open.email || cleanEmail(req.body.email);
  if (!email) return res.status(400).json({ error: "Write a valid email" });
  if ((await q("SELECT 1 FROM users WHERE email=$1", [email])).rows[0]) {
    (fails.get(req.ip) || fails.set(req.ip, []).get(req.ip)).push(Date.now());
    return res.status(409).json({ error: "That email already has an account" });
  }
  const inv = (await q("DELETE FROM invites WHERE token_hash=$1 AND expires_at>now() RETURNING role, pages", [sha(String(token))])).rows[0];
  if (!inv) return bad();
  await q("INSERT INTO users (email,name,pw,role,pages) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (email) DO NOTHING", [email, String(name).trim(), hashPw(String(password)), inv.role, inv.pages]);
  res.json({ email });
}));

const api = express.Router();
api.use((req, res, next) => auth(req, res, next).catch((e) => { console.error(e); res.status(500).json({ error: "server error" }); }));
app.use("/api", api);

const RANK = { viewer: 0, member: 1, manager: 2, owner: 3 };
const need = (role) => (req, res, next) => (RANK[req.user.role] >= RANK[role] ? next() : res.status(403).json({ error: "You don't have permission for this" }));
/* viewers are read-only */
api.use((req, res, next) => (req.method === "GET" || req.method === "HEAD" ? next() : need("member")(req, res, next)));

const safeUrl = (u) => { if (!u) return ""; try { const x = new URL(String(u)); return /^https?:$/.test(x.protocol) ? x.toString() : null; } catch { return null; } };
const SECTIONS = ["needs", "offers", "grants", "tenders", "ideas", "future"];
const UNSCORED = ["grants", "future"];
const dateOrNull = (d) => (/^\d{4}-\d{2}-\d{2}$/.test(d || "") && !isNaN(Date.parse(d)) ? d : null);

/* which pages each account may open. NULL means all; the owner always has all. */
const PAGES = ["news", "needs", "offers", "tenders", "near", "grants", "ideas", "future", "info", "harale", "mine", "list", "tasks", "people", "team", "integrations"];
// NULL means every page
const pageList = (v) => { const list = v && PAGES.filter((p) => v.includes(p)); return !list || list.length === PAGES.length ? null : list; };
const CARD_PAGES = ["needs", "offers", "grants", "tenders", "ideas", "future"];
const has = (req, page) => req.user.role === "owner" || !req.user.pages || req.user.pages.includes(page);
const seesCard = async (req, sql, id) => { const r = (await q(sql, [id])).rows[0]; return !r || !r.section || has(req, r.section); };
const CARD_OF = {
  opportunities: "SELECT section FROM opportunities WHERE id=$1",
  notes: "SELECT o.section FROM notes x JOIN opportunities o ON o.id=x.opportunity_id WHERE x.id=$1",
  tasks: "SELECT o.section FROM tasks x JOIN opportunities o ON o.id=x.opportunity_id WHERE x.id=$1",
  documents: "SELECT o.section FROM documents x JOIN opportunities o ON o.id=x.opportunity_id WHERE x.id=$1",
};
api.post("/me/password", wrap(async (req, res) => {
  const { current = "", password = "" } = req.body || {}, key = "pw:" + req.user.id;
  if (locked(key, 8)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const me = (await q("SELECT pw FROM users WHERE id=$1", [req.user.id])).rows[0];
  if (!checkPw(String(current), me.pw)) { tries(key).push(Date.now()); return res.status(400).json({ error: "The current password is wrong" }); }
  if (String(password).length < 10) return res.status(400).json({ error: "Password needs at least 10 characters" });
  await q("UPDATE users SET pw=$2 WHERE id=$1", [req.user.id, hashPw(String(password))]);
  // every other phone and computer is signed out
  await q("DELETE FROM sessions WHERE user_id=$1 AND id<>$2", [req.user.id, sha(parseCookies(req).sid)]);
  res.json({ ok: true });
}));
const blocked = (res) => res.status(403).json({ error: "You don't have permission for this" });
for (const [root, sql] of Object.entries(CARD_OF)) api.use(`/${root}/:id`, (req, res, next) =>
  seesCard(req, sql, parseInt(req.params.id, 10) || 0).then((ok) => (ok ? next() : blocked(res))).catch(next));
api.use(["/venues", "/harale"], (req, res, next) => (has(req, "harale") ? next() : blocked(res)));
for (const [root, page] of [["companies", "people"], ["contacts", "people"], ["sources", "integrations"]]) api.use(`/${root}`, (req, res, next) =>
  has(req, page) ? next() : req.method === "GET" ? res.json([]) : blocked(res));

api.get("/me", (req, res) => res.json(req.user));
api.get("/team", wrap(async (req, res) => res.json((await q(`SELECT u.id, COALESCE(NULLIF(u.name,''), split_part(u.email,'@',1)) AS name, u.email, u.role, u.pages,
  (SELECT count(*) FROM opportunities o WHERE o.owner_id=u.id AND o.status NOT IN ('lost','ignored'))::int AS cards,
  (SELECT count(*) FROM opportunities o WHERE o.owner_id=u.id AND o.status='won')::int AS wins
  FROM users u ORDER BY u.id`)).rows.map(({ pages, email, cards, wins, ...u }) => ({ ...u,
    ...(has(req, "team") ? { email, cards, wins } : {}), ...(req.user.role === "owner" ? { pages } : {}) })))));

/* opportunities */
api.get("/opportunities", wrap(async (req, res) => {
  const r = await q(`SELECT o.id,o.ref,o.title,o.country,o.type,o.posted::text AS posted,o.url,o.score,o.status,o.company_id,o.first_seen,
    o.section,o.sector,o.deal_type,o.summary,o.funder,
    o.follow_up::text AS follow_up,o.deal_value::float AS deal_value,o.deal_currency,
    COALESCE(o.country = 'Georgia' OR o.url LIKE 'https://ideas.dk.ge/%' OR (s.kind = 'een' AND s.url LIKE '%tc%3A3150%')
      OR concat_ws(' ', o.title, o.summary, o.details->>'Targeted Countries') ~* '\\mgeorgia(n)?\\M|საქართველო|ქართულ', false) AS georgia,o.amount,o.deadline::text AS deadline,o.owner_id,
    COALESCE(NULLIF(u.name,''), split_part(u.email,'@',1)) AS owner, s.id AS source_id, s.name AS source, c.name AS company,
    (SELECT count(*) FROM tasks t WHERE t.opportunity_id=o.id AND NOT t.done)::int AS open_tasks,
    (SELECT count(*) FROM notes n WHERE n.opportunity_id=o.id)::int AS comments,
    (SELECT body FROM notes n WHERE n.opportunity_id=o.id ORDER BY n.id DESC LIMIT 1) AS last_comment
    FROM opportunities o LEFT JOIN sources s ON s.id=o.source_id LEFT JOIN companies c ON c.id=o.company_id LEFT JOIN users u ON u.id=o.owner_id
    ORDER BY o.score DESC, o.posted DESC NULLS LAST, o.id`);
  res.json(r.rows.filter((o) => has(req, o.section)));
}));

api.get("/alerts", need("owner"), (req, res) => res.json({ ready: tgReady() }));
api.post("/alerts/test", need("owner"), wrap(async (req, res) => {
  if (!tgReady()) return res.status(400).json({ error: "Telegram is not set up yet" });
  try { await sendTelegram(await alertText()); } catch (e) { return res.status(400).json({ error: e.message }); }
  res.json({ ok: true });
}));

/* Harale: bars and restaurants */
const STAGES = ["to visit", "visited", "tasting", "negotiating", "selling", "no"];
const VENUE_TEXT = ["name", "district", "address", "contact", "phone", "product", "notes"];
function venueFields(b) {
  const out = {};
  for (const k of VENUE_TEXT) if (b[k] !== undefined) out[k] = String(b[k] ?? "").trim().slice(0, k === "notes" ? 4000 : 200);
  if (STAGES.includes(b.stage)) out.stage = b.stage;
  if (["factory", "shop", "bar", "restaurant", "club", "other"].includes(b.kind)) out.kind = b.kind;
  if (b.next_date !== undefined) out.next_date = dateOrNull(b.next_date);
  return out;
}
/* cards can be given to a person who is allowed to open Harale, and discussed in comments */
const haPeople = async () => (await q("SELECT id, COALESCE(NULLIF(name,''), split_part(email,'@',1)) AS name, role, pages FROM users ORDER BY id")).rows
  .filter((u) => u.role === "owner" || !u.pages || u.pages.includes("harale")).map(({ id, name }) => ({ id, name }));
async function assignee(b, f) {
  if (b.assignee_id === undefined) return true;
  if (b.assignee_id === "" || b.assignee_id === null) { f.assignee_id = null; return true; }
  const who = (await haPeople()).find((u) => u.id === Number(b.assignee_id));
  if (who) f.assignee_id = who.id;
  return !!who;
}
const WHO = (t, col) => `(SELECT COALESCE(NULLIF(a.name,''), split_part(a.email,'@',1)) FROM users a WHERE a.id=${t}.assignee_id) AS assignee,
  (SELECT count(*)::int FROM harale_comments c WHERE c.${col}=${t}.id) AS comments`;
api.get("/harale/people", wrap(async (req, res) => res.json(await haPeople())));
const target = (b) => (b.venue ? ["venue_id", "venues", parseInt(b.venue, 10) || 0] : ["item_id", "harale_items", parseInt(b.item, 10) || 0]);
api.get("/harale/comments", wrap(async (req, res) => {
  const [col, , id] = target(req.query);
  const rows = (await q(`SELECT c.id, c.body, c.created_at, c.user_id, COALESCE(NULLIF(u.name,''), split_part(u.email,'@',1)) AS author
    FROM harale_comments c LEFT JOIN users u ON u.id=c.user_id WHERE c.${col}=$1 ORDER BY c.id`, [id])).rows;
  res.json(rows.map((x) => ({ ...x, can_delete: ownItem(req, x) })));
}));
api.post("/harale/comments", wrap(async (req, res) => {
  const [col, table, id] = target(req.body || {}), body = String(req.body?.body ?? "").trim().slice(0, 4000);
  if (!body) return res.status(400).json({ error: "Write something first" });
  if (!(await q(`SELECT 1 FROM ${table} WHERE id=$1`, [id])).rows[0]) return res.status(404).json({ error: "not found" });
  await q(`INSERT INTO harale_comments (${col}, user_id, body) VALUES ($1,$2,$3)`, [id, req.user.id, body]);
  res.json({ ok: true });
}));
api.delete("/harale/comments/:id", wrap(async (req, res) => {
  const x = (await q("SELECT user_id FROM harale_comments WHERE id=$1", [+req.params.id])).rows[0];
  if (x && !ownItem(req, x)) return res.status(403).json({ error: "You don't have permission for this" });
  await q("DELETE FROM harale_comments WHERE id=$1", [+req.params.id]); res.json({ ok: true });
}));
api.get("/venues", wrap(async (req, res) => res.json((await q(`SELECT *, next_date::text AS next_date, ${WHO("venues", "venue_id")} FROM venues ORDER BY venues.next_date NULLS LAST, name`)).rows)));
api.post("/venues", wrap(async (req, res) => {
  const f = venueFields(req.body || {}); if (!f.name) return res.status(400).json({ error: "name required" });
  const k = Object.keys(f);
  res.json((await q(`INSERT INTO venues (${k.join(",")}) VALUES (${k.map((_, i) => "$" + (i + 1))}) RETURNING id`, Object.values(f))).rows[0]);
}));
/* many places at once: one per line, "name | address | note"; names already saved are skipped */
async function addPlaces(text, kind) {
  const seen = new Set((await q("SELECT lower(name) AS n FROM venues")).rows.map((r) => r.n));
  let added = 0, skipped = 0;
  for (const line of String(text ?? "").split("\n").slice(0, 200)) {
    const [name, address = "", ...note] = line.split("|").map((s) => s.trim());
    const f = venueFields({ name, address, notes: note.join(" | "), kind });
    if (!f.name) continue;
    if (seen.has(f.name.toLowerCase())) { skipped++; continue; }
    seen.add(f.name.toLowerCase());
    const k = Object.keys(f);
    await q(`INSERT INTO venues (${k.join(",")}) VALUES (${k.map((_, i) => "$" + (i + 1))})`, Object.values(f));
    added++;
  }
  return { added, skipped };
}
api.post("/venues/bulk", wrap(async (req, res) => res.json(await addPlaces(req.body?.text, req.body?.kind))));
api.patch("/venues/:id", wrap(async (req, res) => {
  const f = venueFields(req.body || {});
  if (f.name === "") return res.status(400).json({ error: "name required" });
  if (!(await assignee(req.body || {}, f))) return res.status(400).json({ error: "That person cannot open Harale" });
  const k = Object.keys(f);
  if (k.length) await q(`UPDATE venues SET ${k.map((c, i) => `${c}=$${i + 1}`)} WHERE id=$${k.length + 1}`, [...Object.values(f), +req.params.id]);
  res.json({ ok: true });
}));
api.delete("/venues/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM venues WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));
/* calendar file, so the phone itself does the reminding at 09:00 on the day */
api.get("/venues/:id/calendar.ics", wrap(async (req, res) => {
  const v = (await q("SELECT id, name, address, phone, next_date::text AS next_date FROM venues WHERE id=$1", [+req.params.id])).rows[0];
  if (!v || !v.next_date) return res.status(404).json({ error: "no date set" });
  const ics = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/\r?\n|\r/g, "\\n").replace(/([;,])/g, "\\$1");
  const day = v.next_date.replace(/-/g, "");
  res.set({ "Content-Type": "text/calendar; charset=utf-8", "Content-Disposition": `inline; filename="harale-${v.id}.ics"` });
  res.send(["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//KODORIGROUP//CRM//EN", "BEGIN:VEVENT", `UID:venue-${v.id}-${day}@kodorigroup`, `DTSTAMP:${new Date().toISOString().replace(/[-:]|\.\d+/g, "")}`,
    `DTSTART;VALUE=DATE:${day}`, `SUMMARY:${ics("Harale: contact " + v.name)}`, `LOCATION:${ics(v.address)}`, `DESCRIPTION:${ics(v.phone)}`,
    "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Harale", "TRIGGER:PT9H", "END:VALARM", "END:VEVENT", "END:VCALENDAR", ""].join("\r\n"));
}));

/* Harale: strategy, marketing, ads, needs, costs, vision and updates */
const HA_TABS = { strategy: ["idea", "doing", "done"], marketing: ["idea", "planned", "done"], ads: ["planned", "running", "finished"], needs: ["needed", "ordered", "have it"], costs: ["planned", "paid"], vision: ["idea", "goal", "reached"], updates: [] };
function itemFields(b, tab) {
  const out = {};
  for (const k of ["title", "body", "place", "result"]) if (b[k] !== undefined) out[k] = String(b[k] ?? "").trim().slice(0, k === "title" || k === "place" ? 200 : 4000);
  if (HA_TABS[tab].includes(b.status)) out.status = b.status;
  if (b.on_date !== undefined) out.on_date = dateOrNull(b.on_date);
  if (b.cost !== undefined) { const v = b.cost === "" || b.cost === null ? null : Number(b.cost); if (v !== null && !(v >= 0 && v < 1e12)) return { error: "Enter the amount as a number" }; out.cost = v; }
  if (b.link !== undefined) { const u = safeUrl(b.link && !/^[a-z][a-z0-9+.-]*:/i.test(b.link) ? "https://" + b.link : b.link); if (u === null) return { error: "The link must start with http:// or https://" }; out.link = u; }
  return out;
}
const ownItem = (req, x) => RANK[req.user.role] >= RANK.manager || (RANK[req.user.role] >= RANK.member && x.user_id === req.user.id);
api.get("/harale/items", wrap(async (req, res) => {
  const tab = String(req.query.tab || "");
  if (!Object.hasOwn(HA_TABS, tab)) return res.status(400).json({ error: "bad tab" });
  const rows = (await q(`SELECT h.id, h.title, h.body, h.status, h.on_date::text AS on_date, h.cost::float AS cost, h.place, h.result, h.link, h.user_id, h.created_at,
    COALESCE(NULLIF(u.name,''), split_part(u.email,'@',1)) AS author, h.assignee_id, ${WHO("h", "item_id")} FROM harale_items h LEFT JOIN users u ON u.id=h.user_id WHERE h.tab=$1
    ORDER BY ${tab === "updates" ? "h.id DESC" : "h.on_date NULLS LAST, h.id DESC"}`, [tab])).rows;
  res.json(rows.map((x) => ({ ...x, can_delete: ownItem(req, x) })));
}));
api.post("/harale/items", wrap(async (req, res) => {
  const b = req.body || {}, tab = String(b.tab || "");
  if (!Object.hasOwn(HA_TABS, tab)) return res.status(400).json({ error: "bad tab" });
  const f = itemFields(b, tab); if (f.error) return res.status(400).json(f);
  if (tab === "updates" ? !f.body : !f.title) return res.status(400).json({ error: "title required" });
  if (!f.status && HA_TABS[tab][0]) f.status = HA_TABS[tab][0];
  Object.assign(f, { tab, user_id: req.user.id });
  const k = Object.keys(f);
  res.json((await q(`INSERT INTO harale_items (${k.join(",")}) VALUES (${k.map((_, i) => "$" + (i + 1))}) RETURNING id`, Object.values(f))).rows[0]);
}));
api.patch("/harale/items/:id", wrap(async (req, res) => {
  const x = (await q("SELECT tab FROM harale_items WHERE id=$1", [+req.params.id])).rows[0];
  if (!x) return res.status(404).json({ error: "not found" });
  const f = itemFields(req.body || {}, x.tab); if (f.error) return res.status(400).json(f);
  if (f.title === "") return res.status(400).json({ error: "title required" });
  if (!(await assignee(req.body || {}, f))) return res.status(400).json({ error: "That person cannot open Harale" });
  const k = Object.keys(f);
  if (k.length) await q(`UPDATE harale_items SET ${k.map((c, i) => `${c}=$${i + 1}`)} WHERE id=$${k.length + 1}`, [...Object.values(f), +req.params.id]);
  res.json({ ok: true });
}));
api.delete("/harale/items/:id", wrap(async (req, res) => {
  const x = (await q("SELECT user_id FROM harale_items WHERE id=$1", [+req.params.id])).rows[0];
  if (x && !ownItem(req, x)) return res.status(403).json({ error: "You don't have permission for this" });
  await q("DELETE FROM harale_items WHERE id=$1", [+req.params.id]); res.json({ ok: true });
}));

/* Private link for Claude and scripts. It reaches the Harale page only and cannot delete anything.
   Only the owner can make it; the database keeps a hash, so the link is shown once. */
const readLink = async () => { const r = (await q("SELECT value FROM meta WHERE key='harale_link'")).rows[0]; return r ? JSON.parse(r.value) : null; };
api.get("/admin/link", need("owner"), wrap(async (req, res) => { const l = await readLink(); res.json({ on: !!l, made: l?.at || null }); }));
api.post("/admin/link", need("owner"), wrap(async (req, res) => {
  const key = crypto.randomBytes(32).toString("base64url");
  await q("INSERT INTO meta (key, value) VALUES ('harale_link', $1) ON CONFLICT (key) DO UPDATE SET value=$1", [JSON.stringify({ h: sha(key), user: req.user.id, at: new Date().toISOString().slice(0, 10) })]);
  res.json({ path: "/mcp/" + key });
}));
api.delete("/admin/link", need("owner"), wrap(async (req, res) => { await q("DELETE FROM meta WHERE key='harale_link'"); res.json({ ok: true }); }));

const str = { type: "string" };
const PLACE_PROPS = Object.fromEntries([...VENUE_TEXT, "stage", "kind", "next_date"].map((k) => [k, str]));
const ITEM_PROPS = { title: str, body: str, place: str, result: str, link: str, status: str, on_date: str, cost: { type: "number" } };
const TAB = { type: "string", enum: Object.keys(HA_TABS) };
const TOOLS = [
  { name: "read_harale", description: "Read the whole Harale page: places and the cards of every tab.", inputSchema: { type: "object", properties: {} } },
  { name: "add_places", description: "Add places. text: one place per line as 'name | address | note'. Names already saved are skipped. kind: factory, shop, bar, restaurant, club or other.", inputSchema: { type: "object", properties: { text: str, kind: str }, required: ["text"] } },
  { name: "update_place", description: `Change one place by id. stage: ${STAGES.join(", ")}. next_date: YYYY-MM-DD.`, inputSchema: { type: "object", properties: { id: { type: "integer" }, ...PLACE_PROPS }, required: ["id"] } },
  { name: "add_card", description: "Add a card to a tab. 'updates' needs body, other tabs need title. status by tab: " + Object.entries(HA_TABS).map(([k, v]) => `${k}: ${v.join("/") || "none"}`).join("; "), inputSchema: { type: "object", properties: { tab: TAB, ...ITEM_PROPS }, required: ["tab"] } },
  { name: "update_card", description: "Change one card by id.", inputSchema: { type: "object", properties: { id: { type: "integer" }, ...ITEM_PROPS }, required: ["id"] } },
];
const set = async (table, f, id) => { const k = Object.keys(f); if (!k.length) throw new Error("nothing to change");
  const r = await q(`UPDATE ${table} SET ${k.map((c, i) => `${c}=$${i + 1}`)} WHERE id=$${k.length + 1}`, [...Object.values(f), id]); if (!r.rowCount) throw new Error("not found"); return { ok: true }; };
async function runTool(name, a, link) {
  if (name === "read_harale") return {
    places: (await q("SELECT id, name, kind, stage, district, address, contact, phone, product, notes, next_date::text AS next_date FROM venues ORDER BY id")).rows,
    cards: (await q("SELECT id, tab, title, body, status, on_date::text AS on_date, cost::float AS cost, place, result, link FROM harale_items ORDER BY tab, id")).rows,
  };
  if (name === "add_places") return addPlaces(a.text, a.kind);
  if (name === "update_place") { const f = venueFields(a); if (f.name === "") throw new Error("name required"); return set("venues", f, parseInt(a.id, 10) || 0); }
  if (name === "add_card") {
    const tab = String(a.tab || ""); if (!Object.hasOwn(HA_TABS, tab)) throw new Error("bad tab");
    const f = itemFields(a, tab); if (f.error) throw new Error(f.error);
    if (tab === "updates" ? !f.body : !f.title) throw new Error("title required");
    if (!f.status && HA_TABS[tab][0]) f.status = HA_TABS[tab][0];
    const owner = (await q("SELECT id FROM users WHERE id=$1", [link.user])).rows[0];
    Object.assign(f, { tab, user_id: owner ? owner.id : null });
    const k = Object.keys(f);
    return (await q(`INSERT INTO harale_items (${k.join(",")}) VALUES (${k.map((_, i) => "$" + (i + 1))}) RETURNING id`, Object.values(f))).rows[0];
  }
  if (name === "update_card") {
    const id = parseInt(a.id, 10) || 0, x = (await q("SELECT tab FROM harale_items WHERE id=$1", [id])).rows[0];
    if (!x) throw new Error("not found");
    const f = itemFields(a, x.tab); if (f.error) throw new Error(f.error); if (f.title === "") throw new Error("title required");
    return set("harale_items", f, id);
  }
  throw new Error("unknown tool");
}
// Model Context Protocol over HTTP: the key is the last part of the link, or an "Authorization: Bearer" header
app.all(["/mcp", "/mcp/:key"], wrap(async (req, res) => {
  res.set("Cache-Control", "no-store");
  const key = req.params.key || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  const link = await readLink();
  if (!link || !key || sha(key) !== link.h) return res.status(404).json({ error: "not found" });
  if (req.method !== "POST") return res.status(405).set("Allow", "POST").json({ error: "POST only" });
  const { id, method, params = {} } = req.body || {};
  const reply = (result) => res.json({ jsonrpc: "2.0", id, result });
  if (id === undefined) return res.status(202).end();
  if (method === "initialize") return reply({ protocolVersion: params.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "kodorigroup-harale", version: "1.0.0" } });
  if (method === "ping") return reply({});
  if (method === "tools/list") return reply({ tools: TOOLS });
  if (method === "tools/call") {
    try { return reply({ content: [{ type: "text", text: JSON.stringify(await runTool(params.name, params.arguments || {}, link)) }] }); }
    catch (e) { console.error(e.message); return reply({ content: [{ type: "text", text: "Error: " + (/^(nothing to change|not found|bad tab|title required|name required|unknown tool|Enter the amount|The link must)/.test(e.message) ? e.message : "could not do that") }], isError: true }); }
  }
  res.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
}));

/* points behind a score. Exact when they add up; otherwise only what helps or hurts is shown, never invented numbers. */
function scoreParts(o) {
  const n = o.score, p = [];
  if (o.section === "grants") return [["Grants are not scored automatically", n]];
  if (o.section === "future" && !o.score_hand) return [["Your own ideas are not scored automatically", n]];
  if (o.section === "tenders" && o.deal_type === "Tender" && !o.score_hand && o.sector) {
    p.push(["Starting points for a public tender: formal rules, real competition", 30]);
    if (o.country === "Georgia") p.push(["The buyer or project is in Georgia", 10]);
    if (o.sector === "Goods") p.push(["Goods: you can source them from a supplier", 10]);
    if (o.sector === "Works") p.push(["Construction works need equipment, licences and staff", -10]);
    if (o.deadline && (new Date(o.deadline) - new Date(o.first_seen)) / 864e5 > 14) p.push(["More than two weeks to prepare when found", 6]);
    const diff = n - p.reduce((s, x) => s + x[1], 0);
    return diff ? [...p, ["Other adjustment", diff]] : p;
  }
  if (!o.score_hand && o.parts && o.parts.reduce((t, x) => t + x[1], 0) === n) return o.parts;
  if (o.score_hand) return [["Set by hand. The factors below are for guidance.", null], ...(o.parts || []).filter((x) => x[1] < 0 || x[1] <= 14).map(([label, v]) => [label, v > 0 ? "▲" : "▼"])];
  return [["Starting points for a card added by hand or from another site", n]];
}

/* read the original listing: what they ask for, what the partner must do, which countries */
const STUDY_HOSTS = ["een.ec.europa.eu", "ideas.dk.ge"];
const studiable = (u) => { try { const x = new URL(u); return x.protocol === "https:" && STUDY_HOSTS.includes(x.hostname); } catch { return false; } };
const REQUIREMENTS = [
  ["certificates|certif|compliance|compliant|\\bCE\\b|regulation|სერტიფიკ|სტანდარტ", "Collect the certificates and EU compliance documents for the product"],
  ["quality|ხარისხ", "Show proof of quality: samples, photos, test results"],
  ["sample|ნიმუშ", "Prepare product samples and know the cost of sending them"],
  ["reliab|deliver|lead time|logistic|shipping|მიწოდებ|ლოჯისტ", "Work out delivery time, transport cost and how much you can ship each month"],
  ["capacity|volume|quantit|minimum order|large scale|რაოდენობ|მოცულობ", "Confirm the quantity you can supply and your minimum order"],
  ["pric|cost.competitive|competitive cost|ფას", "Prepare a price list with delivery terms"],
  ["documentation|catalogue|catalog|technical data|data ?sheet|დოკუმენტ|კატალოგ", "Prepare a catalogue and technical data sheets in English"],
  ["marketing material|promotional|brand materials|მარკეტინგ", "Prepare marketing material the partner can use"],
  ["experience|track record|proven|გამოცდილებ", "Write down your experience and two or three reference clients"],
  ["exclusiv|ექსკლუზ", "Decide whether you can accept or offer exclusivity, and on what terms"],
  ["organic|food|ingredient|HACCP|ISO ?22000|სურსათ|საკვებ", "Check the food safety papers required (for example HACCP)"],
  ["sales network|distribution network|sales channel|market knowledge|local market|გაყიდვების ქსელ", "Describe your sales network and the customers you can reach"],
  ["after.sales|technical support|maintenance|installation|training", "Plan who will give after-sales service and technical support"],
  ["invest|capital|ინვესტიც|კაპიტალ", "Work out how much money you need and where it comes from"],
];
function parseListing(html, url) {
  const $ = cheerio.load(html);
  $("br").replaceWith("\n"); $("li").prepend("- "); $("p, li, div, ul, ol, h2, h3").append("\n");
  const clean = (t) => t.replace(/[ \t\u00a0]+/g, " ").replace(/ ?\n ?/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 2500);
  const f = {};
  if (new URL(url).hostname === "ideas.dk.ge") {
    const text = $("article p, main p").map((_, p) => clean($(p).text())).get().filter((t) => t.length > 40).join("\n\n");
    if (text) f["Full Description"] = text.slice(0, 2500);
  } else {
    $("dt").each((_, dt) => {
      const k = $(dt).text().replace(/\s+/g, " ").trim(), v = clean($(dt).next("dd").text());
      if (k && v && !f[k]) f[k] = v;
    });
  }
  return f;
}
const WANTED = ["Full Description", "Technical Specification or Expertise Sought", "Expected Role of a Partner", "Type and Size of Partner", "Advantages and Innovations", "Stage of Development", "Targeted Countries", "Term of Validity"];
function analyse(f) {
  if (!f) return null;
  const want = ["Technical Specification or Expertise Sought", "Expected Role of a Partner", "Full Description"].map((k) => f[k] || "").join("\n");
  const sentences = want.split(/(?<=[.!?;])\s+|\n+/).map((x) => x.replace(/^- /, "").trim()).filter(Boolean);
  const needs = [];
  for (const [re, step] of REQUIREMENTS) {
    const hit = sentences.find((x) => new RegExp(re, "i").test(x));
    if (hit) needs.push({ step, quote: hit.length > 220 ? hit.slice(0, 217) + "..." : hit });
  }
  const countries = f["Targeted Countries"] || f["Targeted countries"] || "";
  const georgia = !countries ? null : /all countries|world/i.test(countries) || /\bGeorgia\b/.test(countries) ? "yes" : "unlisted";
  const end = /-\s*(\d{1,2} [A-Z][a-z]+ \d{4})/.exec(f["Term of Validity"] || "")?.[1];
  const expired = end ? new Date(end + " 23:59:59 UTC") < new Date() : false;
  return { needs, georgia, expired, sections: WANTED.filter((k) => f[k]).map((k) => [k, f[k]]) };
}

function whyScore(o) {
  if (o.section === "grants") return ["Grants are not scored automatically. Set the score yourself when you know how well it fits."];
  if (o.score_hand) return ["This score was set by hand."];
  if (o.section === "future") return ["Your own ideas are not scored automatically. Set the score yourself after you test the idea."];
  return ["Cards are sorted by what the other side wants: buyers, sales partners and franchises, or ideas and research.", "The score shows how easy it is for someone starting with no product of their own."];
}
api.get("/opportunities/:id", wrap(async (req, res) => {
  const id = +req.params.id;
  const o = (await q("SELECT o.*, o.posted::text AS posted, o.deadline::text AS deadline, o.follow_up::text AS follow_up, o.deal_value::float AS deal_value, s.name AS source FROM opportunities o LEFT JOIN sources s ON s.id=o.source_id WHERE o.id=$1", [id])).rows[0];
  if (!o) return res.status(404).json({ error: "not found" });
  const [notes, tasks, docs] = await Promise.all([
    q(`SELECT n.id, n.body, n.created_at, n.user_id, COALESCE(NULLIF(u.name,''), split_part(u.email,'@',1), 'Earlier note') AS author
       FROM notes n LEFT JOIN users u ON u.id=n.user_id WHERE n.opportunity_id=$1 ORDER BY n.id`, [id]),
    q("SELECT id, title, due::text AS due, done, plan, user_id FROM tasks WHERE opportunity_id=$1 ORDER BY done, due NULLS LAST, id", [id]),
    q("SELECT id, name, size, created_at FROM documents WHERE opportunity_id=$1 ORDER BY id DESC", [id]),
  ]);
  res.json({ ...o, parts: scoreParts(o), study: analyse(o.details), studiable: studiable(o.url), why: whyScore(o), noteList: notes.rows, tasks: tasks.rows, documents: docs.rows });
}));
const STATUSES = ["new", "interested", "contacted", "negotiating", "won", "lost", "ignored"];
api.patch("/opportunities/:id", wrap(async (req, res) => {
  const b = req.body || {}, sets = [], vals = [];
  const add = (col, v) => { vals.push(v); sets.push(`${col}=$${vals.length}`); };
  if (b.status !== undefined) { if (!STATUSES.includes(b.status)) return res.status(400).json({ error: "bad status" }); add("status", b.status); }
  if (b.section !== undefined) { if (!SECTIONS.includes(b.section)) return res.status(400).json({ error: "bad section" }); if (!has(req, b.section)) return blocked(res); add("section", b.section); }
  if (b.company_id !== undefined) add("company_id", b.company_id || null);
  if (b.contact_id !== undefined) add("contact_id", b.contact_id || null);
  if (b.owner_id !== undefined) add("owner_id", b.owner_id || null);
  if (b.follow_up !== undefined) add("follow_up", dateOrNull(b.follow_up));
  if (b.deal_value !== undefined) { const v = b.deal_value === "" || b.deal_value === null ? null : Number(b.deal_value); if (v !== null && !(v >= 0 && v < 1e12)) return res.status(400).json({ error: "Enter the amount as a number" }); add("deal_value", v); }
  if (b.deal_currency !== undefined) add("deal_currency", ["GEL", "USD", "EUR", "RUB", "TRY"].includes(b.deal_currency) ? b.deal_currency : "GEL");
  if (b.funder !== undefined) add("funder", String(b.funder));
  if (b.amount !== undefined) add("amount", String(b.amount));
  if (b.deadline !== undefined) add("deadline", dateOrNull(b.deadline));
  if (b.score !== undefined) { add("score", Math.max(0, Math.min(100, +b.score || 0))); add("score_hand", true); }
  if (!sets.length) return res.json({ ok: true });
  vals.push(+req.params.id);
  await q(`UPDATE opportunities SET ${sets.join(",")}, updated_at=now() WHERE id=$${vals.length}`, vals);
  res.json({ ok: true });
}));
api.post("/opportunities/:id/take", wrap(async (req, res) => {
  const r = await q(`UPDATE opportunities SET owner_id=$2, status=CASE WHEN status='new' THEN 'interested' ELSE status END, updated_at=now()
    WHERE id=$1 AND (owner_id IS NULL OR owner_id=$2 OR $3) RETURNING id`, [+req.params.id, req.user.id, RANK[req.user.role] >= RANK.manager]);
  if (!r.rows[0]) return res.status(409).json({ error: "A teammate already has this card" });
  res.json({ ok: true });
}));
api.post("/opportunities", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.title) return res.status(400).json({ error: "title required" });
  const url = safeUrl(b.url); if (url === null) return res.status(400).json({ error: "The link must start with http:// or https://" });
  const section = SECTIONS.includes(b.section) ? b.section : "needs";
  if (!has(req, section)) return blocked(res);
  let src = (await q("SELECT id FROM sources WHERE kind='manual' AND name='Added by hand' LIMIT 1")).rows[0];
  if (!src) src = (await q("INSERT INTO sources (name, kind, enabled) VALUES ('Added by hand','manual',false) RETURNING id")).rows[0];
  const ref = "M" + Date.now();
  const r = await q(`INSERT INTO opportunities (source_id, ref, title, country, type, url, score, status, section, deal_type, funder, amount, deadline, summary)
    VALUES ($1,$2,$3,$4,'B',$5,$6,'new',$7,$8,$9,$10,$11,$12) RETURNING id`,
    [src.id, ref, String(b.title), b.country || "Georgia", url, UNSCORED.includes(section) ? 0 : 30, section, section === "grants" ? "Grant" : section === "future" ? "Business idea" : dealOf(b.title), b.funder || null, b.amount || null, dateOrNull(b.deadline), String(b.summary || "").trim().slice(0, 4000) || null]);
  res.json({ id: r.rows[0].id });
}));
api.delete("/opportunities/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM opportunities WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

api.post("/opportunities/:id/study", wrap(async (req, res) => {
  const o = (await q("SELECT id, url FROM opportunities WHERE id=$1", [+req.params.id])).rows[0];
  if (!o) return res.status(404).json({ error: "not found" });
  if (!studiable(o.url)) return res.status(400).json({ error: "This listing can't be read automatically" });
  let f = {};
  try { f = parseListing(await getHtml(o.url), o.url); } catch (e) { console.error("study", o.id, e.message); }
  if (!Object.keys(f).length) return res.status(502).json({ error: "Could not read the original listing" });
  await q("UPDATE opportunities SET details=$2 WHERE id=$1", [o.id, JSON.stringify(f)]);
  res.json({ ok: true });
}));

/* step by step plans: fixed templates, [days from today, step] */
const PLANS = {
  future: [[0, "Write who will buy this and why"], [3, "Check competitors and prices in shops"], [7, "Talk to 20 possible customers"], [12, "Get prices for equipment, materials and rent"], [18, "Work out cost, price and profit"], [25, "Make a small test batch and try to sell it"], [40, "Decide: continue, change or drop"]],
  ideas: [[0, "Write down who would pay for this and why"], [3, "Talk to 5 possible customers"], [10, "Work out the costs and a price"], [20, "Try a small test sale"], [30, "Decide: continue or drop it"]],
  sales: [[0, "Read the offer and check the product and price"], [2, "Ask for the price list, samples and your commission or margin"], [7, "Find 3 to 5 shops or companies in Georgia that may buy"], [14, "Ask for territory terms and whether you must buy stock"], [21, "Agree terms in writing (ask a lawyer)"], [35, "Make the first sale and report back"]],
  needs: [[0, "Read the whole listing and note what they ask for"], [1, "Check you can supply it: source, quantity, price"], [3, "Find 2 or 3 possible suppliers and ask for quotes"], [5, "Write a short company introduction"], [7, "Send your expression of interest"], [14, "Follow up if there is no answer"], [21, "Agree a sample or trial order"], [35, "Agree terms and sign the contract (ask a lawyer)"], [60, "Deliver, get paid, and ask for a repeat order"]],
  offers: [[0, "Read the offer and note what is included"], [2, "Ask for all fees, royalties and the minimum investment"], [5, "Check demand and competitors in your market"], [10, "Talk to an existing partner or franchisee"], [14, "Work out costs, income and break-even"], [21, "Have a lawyer review the contract"], [28, "Decide: sign or walk away"]],
  tenders: [[0, "Read the tender documents and note the deadline"], [1, "Check the qualification requirements you must meet"], [2, "Decide whether to bid: can you deliver at a profit?"], [3, "Ask the buyer to clarify anything unclear"], [5, "Get supplier quotes and calculate your price"], [8, "Prepare the documents, forms and bid security"], [10, "Submit the bid before the deadline"], [30, "Track the result and keep the documents"]],
  grants: [[0, "Read the rules and find the deadline"], [1, "Check that your company is eligible"], [3, "List the documents you need"], [7, "Write the project idea and the budget"], [12, "Ask someone to review the draft"], [14, "Submit the application before the deadline"], [30, "Track the answer and note any reporting duties"]],
};
api.post("/opportunities/:id/plan", wrap(async (req, res) => {
  const o = (await q("SELECT id, section, owner_id, details FROM opportunities WHERE id=$1", [+req.params.id])).rows[0];
  if (!o) return res.status(404).json({ error: "not found" });
  const base = (o.deal_type === "Sales partner" ? PLANS.sales : PLANS[o.section]) || PLANS.needs;
  /* listing steps go after the first step and before anything is sent */
  const steps = [base[0], ...(analyse(o.details)?.needs || []).map((n) => [2, n.step]), ...base.slice(1)];
  const have = new Set((await q("SELECT title FROM tasks WHERE opportunity_id=$1", [o.id])).rows.map((r) => r.title));
  const missing = steps.filter(([, title]) => !have.has(title));
  if (!missing.length) return res.status(409).json({ error: "This card already has a plan" });
  for (const [days, title] of missing)
    await q("INSERT INTO tasks (opportunity_id, title, due, user_id, plan) VALUES ($1,$2, current_date + $3::int, $4, true)", [o.id, title, days, o.owner_id || req.user.id]);
  res.json({ ok: true });
}));

/* comments (stored in notes) and tasks */
api.post("/opportunities/:id/notes", wrap(async (req, res) => {
  const body = String((req.body || {}).body || "").trim().slice(0, 4000); if (!body) return res.status(400).json({ error: "empty" });
  await q("INSERT INTO notes (opportunity_id, body, user_id) VALUES ($1,$2,$3)", [+req.params.id, body, req.user.id]); res.json({ ok: true });
}));
api.delete("/notes/:id", wrap(async (req, res) => {
  const r = await q("DELETE FROM notes WHERE id=$1 AND (user_id=$2 OR $3) RETURNING id", [+req.params.id, req.user.id, RANK[req.user.role] >= RANK.manager]);
  if (!r.rows[0]) return res.status(403).json({ error: "You can only delete your own comments" });
  res.json({ ok: true });
}));
api.get("/tasks", wrap(async (req, res) => {
  if (!has(req, "tasks")) return res.json([]);
  const rows = (await q(`SELECT t.id,t.title,t.due::text AS due,t.done,t.user_id,t.opportunity_id,o.title AS opportunity,o.section FROM tasks t LEFT JOIN opportunities o ON o.id=t.opportunity_id ORDER BY t.done, t.due NULLS LAST, t.id`)).rows;
  res.json(rows.filter((t) => !t.section || has(req, t.section)));
}));
api.post("/tasks", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.title) return res.status(400).json({ error: "title required" });
  if (b.opportunity_id ? !(await seesCard(req, CARD_OF.opportunities, parseInt(b.opportunity_id, 10) || 0)) : !has(req, "tasks")) return blocked(res);
  await q("INSERT INTO tasks (opportunity_id, title, due, user_id) VALUES ($1,$2,$3,$4)", [b.opportunity_id || null, b.title, dateOrNull(b.due), req.user.id]); res.json({ ok: true });
}));
api.patch("/tasks/:id", wrap(async (req, res) => {
  const b = req.body || {}, id = +req.params.id;
  if (b.done !== undefined) await q("UPDATE tasks SET done=$2 WHERE id=$1", [id, !!b.done]);
  if (b.title) await q("UPDATE tasks SET title=$2 WHERE id=$1", [id, String(b.title)]);
  if (b.due !== undefined) await q("UPDATE tasks SET due=$2 WHERE id=$1", [id, dateOrNull(b.due)]);
  res.json({ ok: true });
}));
api.delete("/tasks/:id", wrap(async (req, res) => { await q("DELETE FROM tasks WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* companies and contacts */
api.get("/companies", wrap(async (req, res) => res.json((await q("SELECT * FROM companies ORDER BY name")).rows)));
api.post("/companies", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.name) return res.status(400).json({ error: "name required" });
  const site = safeUrl(b.website && !/^https?:/i.test(b.website) ? "https://" + b.website : b.website);
  res.json((await q("INSERT INTO companies (name,country,website,notes) VALUES ($1,$2,$3,$4) RETURNING id", [b.name, b.country || null, site || null, b.notes || null])).rows[0]);
}));
api.delete("/companies/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM companies WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));
api.get("/contacts", wrap(async (req, res) => res.json((await q("SELECT c.*, co.name AS company FROM contacts c LEFT JOIN companies co ON co.id=c.company_id ORDER BY c.name")).rows)));
api.post("/contacts", wrap(async (req, res) => {
  const b = req.body || {}; if (!b.name) return res.status(400).json({ error: "name required" });
  res.json((await q("INSERT INTO contacts (name,email,phone,role,company_id,notes) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id", [b.name, b.email || null, b.phone || null, b.role || null, b.company_id || null, b.notes || null])).rows[0]);
}));
api.delete("/contacts/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM contacts WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* documents: sent as raw bytes, name in ?name= */
api.post("/opportunities/:id/documents", express.raw({ type: "*/*", limit: "15mb" }), wrap(async (req, res) => {
  const name = String(req.query.name || "file").replace(/[^\p{L}\p{N}_.\- ]+/gu, "_").slice(0, 120);
  if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: "empty file" });
  await q("INSERT INTO documents (opportunity_id,name,mime,size,data) VALUES ($1,$2,$3,$4,$5)", [+req.params.id, name, req.headers["content-type"] || "application/octet-stream", req.body.length, req.body]);
  res.json({ ok: true });
}));
api.get("/documents/:id", wrap(async (req, res) => {
  const d = (await q("SELECT * FROM documents WHERE id=$1", [+req.params.id])).rows[0];
  if (!d) return res.status(404).end();
  res.set({ "Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="${encodeURIComponent(d.name)}"` }).send(d.data);
}));
api.delete("/documents/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM documents WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* integrations */
api.get("/sources", wrap(async (req, res) => {
  res.json((await q(`SELECT s.*, (SELECT count(*) FROM opportunities o WHERE o.source_id=s.id)::int AS total FROM sources s ORDER BY s.id`)).rows.map((s) => ({ ...s, running: running.has(s.id) })));
}));
api.post("/sources", need("manager"), wrap(async (req, res) => {
  const b = req.body || {};
  if (!b.name || !["een", "generic", "ideas", "manual"].includes(b.kind)) return res.status(400).json({ error: "name and kind required" });
  if (b.kind !== "manual" && !safeUrl(b.url)) return res.status(400).json({ error: "valid http(s) url required" });
  const r = await q("INSERT INTO sources (name,kind,url,interval_hours,enabled,section) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
    [b.name, b.kind, safeUrl(b.url) || "", Math.max(1, +b.interval_hours || 24), b.kind !== "manual", SECTIONS.includes(b.section) ? b.section : "needs"]);
  res.json(r.rows[0]);
}));
api.patch("/sources/:id", need("manager"), wrap(async (req, res) => {
  const b = req.body || {}, sets = [], vals = [];
  const add = (c, v) => { vals.push(v); sets.push(`${c}=$${vals.length}`); };
  if (b.enabled !== undefined) add("enabled", !!b.enabled);
  if (b.interval_hours !== undefined) add("interval_hours", Math.max(1, +b.interval_hours || 24));
  if (b.name) add("name", b.name);
  if (b.url && safeUrl(b.url)) add("url", safeUrl(b.url));
  if (!sets.length) return res.json({ ok: true });
  vals.push(+req.params.id);
  await q(`UPDATE sources SET ${sets.join(",")} WHERE id=$${vals.length}`, vals); res.json({ ok: true });
}));
api.post("/sources/:id/run", need("manager"), wrap(async (req, res) => { runSource(+req.params.id).catch(console.error); res.json({ started: true }); }));
api.delete("/sources/:id", need("manager"), wrap(async (req, res) => { await q("DELETE FROM sources WHERE id=$1", [+req.params.id]); res.json({ ok: true }); }));

/* admin: accounts and permissions, owner only */
const ROLES = ["viewer", "member", "manager"];
const cleanEmail = (e) => { const x = String(e || "").trim().toLowerCase(); return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x) ? x : null; };
api.post("/admin/users", need("owner"), wrap(async (req, res) => {
  const b = req.body || {}, email = cleanEmail(b.email), pw = String(b.password || "");
  if (!email || !ROLES.includes(b.role)) return res.status(400).json({ error: "valid email and role required" });
  if (pw.length < 10) return res.status(400).json({ error: "Password needs at least 10 characters" });
  const r = await q("INSERT INTO users (email,name,pw,role) VALUES ($1,$2,$3,$4) ON CONFLICT (email) DO NOTHING RETURNING id", [email, String(b.name || "").trim(), hashPw(pw), b.role]);
  if (!r.rows[0]) return res.status(409).json({ error: "That email already has an account" });
  res.json({ ok: true });
}));
api.post("/admin/invites", need("owner"), wrap(async (req, res) => {
  const b = req.body || {}, email = b.email ? cleanEmail(b.email) : "";
  if (email === null || !ROLES.includes(b.role)) return res.status(400).json({ error: "valid email and role required" });
  if (b.pages !== undefined && b.pages !== null && !Array.isArray(b.pages)) return res.status(400).json({ error: "bad pages" });
  if (email && (await q("SELECT 1 FROM users WHERE email=$1", [email])).rows[0]) return res.status(409).json({ error: "That email already has an account" });
  const token = crypto.randomBytes(24).toString("hex");
  if (email) await q("DELETE FROM invites WHERE email=$1", [email]);
  await q("INSERT INTO invites (token_hash,email,role,expires_at,pages) VALUES ($1,$2,$3, now() + interval '7 days', $4)", [sha(token), email, b.role, pageList(b.pages)]);
  res.json({ token });
}));
const notOwner = async (id) => (await q("SELECT 1 FROM users WHERE id=$1 AND role<>'owner'", [id])).rows[0];
api.patch("/admin/users/:id", need("owner"), wrap(async (req, res) => {
  const id = +req.params.id, b = req.body || {};
  if (!(await notOwner(id))) return res.status(400).json({ error: "The owner account can't be changed here" });
  if (b.role !== undefined) { if (!ROLES.includes(b.role)) return res.status(400).json({ error: "bad role" }); await q("UPDATE users SET role=$2 WHERE id=$1", [id, b.role]); }
  if (b.pages !== undefined) {
    if (b.pages !== null && !Array.isArray(b.pages)) return res.status(400).json({ error: "bad pages" });
    await q("UPDATE users SET pages=$2 WHERE id=$1", [id, pageList(b.pages)]);
  }
  if (b.password !== undefined) {
    if (String(b.password).length < 10) return res.status(400).json({ error: "Password needs at least 10 characters" });
    await q("UPDATE users SET pw=$2 WHERE id=$1", [id, hashPw(String(b.password))]);
    await q("DELETE FROM sessions WHERE user_id=$1", [id]);
  }
  res.json({ ok: true });
}));
api.delete("/admin/users/:id", need("owner"), wrap(async (req, res) => {
  const id = +req.params.id;
  if (!(await notOwner(id))) return res.status(400).json({ error: "The owner account can't be removed" });
  await q("DELETE FROM users WHERE id=$1", [id]); res.json({ ok: true });
}));

app.get("/install", (req, res) => res.sendFile(path.join(__dirname, "public", "install.html")));
app.use(express.static(path.join(__dirname, "public")));
// a bad request never shows code or file paths
app.use((e, req, res, next) => { console.error(e.message); if (res.headersSent) return next(e); res.status(e.status || 500).json({ error: "bad request" }); });

bootstrap().then(() => {
  app.listen(PORT, () => console.log("CRM listening on", PORT));
  setTimeout(() => tick().catch(console.error), 15000);
  setInterval(() => tick().catch(console.error), 30 * 60 * 1000);
  setInterval(() => q("DELETE FROM sessions WHERE expires_at<now()").catch(() => {}), 3600000);
}).catch((e) => { console.error(e); process.exit(1); });
