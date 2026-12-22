// Trip sync: GET /t/:code → {version, state} · PUT /t/:code {version, state} → ok, or 409 with the current one.
// One JSON file on disk, CORS open (the page lives on GitHub Pages). Node 18+, no packages.
"use strict";
const http = require("node:http"), fs = require("node:fs"), path = require("node:path");
const PORT = Number(process.env.PORT) || 4060;
const DIR = path.join(__dirname, "data"); fs.mkdirSync(DIR, { recursive: true });
const FILE = path.join(DIR, "trips.json");
let trips = {}; try { trips = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch { trips = {}; }
let t = null; const saveFile = () => { clearTimeout(t); t = setTimeout(() => { fs.writeFileSync(FILE + ".tmp", JSON.stringify(trips)); fs.renameSync(FILE + ".tmp", FILE); }, 200); };
// Optional: Upstash Redis (free) so trips survive restarts on hosts with no disk (Render free tier).
// Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN as environment variables.
const UP = (process.env.UPSTASH_REDIS_REST_URL || "").replace(/\/$/, ""), UPT = process.env.UPSTASH_REDIS_REST_TOKEN || "";
async function redis(...cmd) { const r = await fetch(UP, { method: "POST", headers: { Authorization: "Bearer " + UPT, "Content-Type": "application/json" }, body: JSON.stringify(cmd) }); const j = await r.json(); if (j.error) throw new Error(j.error); return j.result; }
async function getTrip(code) { if (!UP) return trips[code]; const v = await redis("GET", "trip:" + code); return v ? JSON.parse(v) : undefined; }
async function putTrip(code, rec) { if (!UP) { trips[code] = rec; saveFile(); return; } await redis("SET", "trip:" + code, JSON.stringify(rec), "EX", 180 * 86400); }   // expires 180 days after the last change
const MAX = 200 * 1024;                                   // one trip at most 200 KB
const hits = new Map();                                   // ip → timestamps, 120/min
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,PUT,OPTIONS", "Access-Control-Allow-Headers": "Content-Type", "Cache-Control": "no-store" };
const json = (res, code, o) => { res.writeHead(code, { ...CORS, "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };

http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") { res.writeHead(204, CORS); return res.end(); }
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress, now = Date.now();
  const h = (hits.get(ip) || []).filter(x => x > now - 60000); h.push(now); hits.set(ip, h); if (h.length > 120) return json(res, 429, { error: "slow down" });
  const m = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})$/);
  if (!m) { if (req.url === "/") return json(res, 200, { ok: true, storage: UP ? "upstash" : "file" }); return json(res, 404, { error: "not found" }); }
  const code = m[1];
  if (req.method === "GET") { try { const r = await getTrip(code); return json(res, 200, r ? { version: r.version, state: r.state } : { version: 0, state: null }); } catch (e) { return json(res, 500, { error: "storage" }); } }
  if (req.method === "PUT") {
    let body = ""; req.on("data", c => { body += c; if (body.length > MAX) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    try {
      const cur = (await getTrip(code)) || { version: 0, state: null };
      if (Number(b.version) !== cur.version) return json(res, 409, { version: cur.version, state: cur.state });   // someone else saved first
      await putTrip(code, { version: cur.version + 1, state: b.state, at: now });
      if (!UP && Math.random() < 0.01) for (const k in trips) if (now - trips[k].at > 180 * 86400000) delete trips[k];
      return json(res, 200, { version: cur.version + 1 });
    } catch (e) { return json(res, 500, { error: "storage" }); }
  }
  json(res, 405, { error: "method" });
}).listen(PORT, () => console.log(`trip-sync on ${PORT} · storage: ${UP ? "Upstash Redis" : "local file"}`));
