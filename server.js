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

// live locations — separate from the trip state so pins never conflict with plan edits; forgotten after 2 days
const locs = {};
async function getLoc(code) { if (!UP) return locs[code] || { people: {}, meet: null }; const v = await redis("GET", "loc:" + code); return v ? JSON.parse(v) : { people: {}, meet: null }; }
async function putLoc(code, rec) { if (!UP) { locs[code] = rec; return; } await redis("SET", "loc:" + code, JSON.stringify(rec), "EX", 2 * 86400); }

// email inbox — bookings found in members' Gmail by the Apps Script (scripts/gmail-to-trip.gs); waits for a tap in the app
const inboxes = {};
async function getInbox(code) { if (!UP) return inboxes[code] || { items: [], seen: [] }; const v = await redis("GET", "inbox:" + code); return v ? JSON.parse(v) : { items: [], seen: [] }; }
async function putInbox(code, rec) { if (!UP) { inboxes[code] = rec; return; } await redis("SET", "inbox:" + code, JSON.stringify(rec), "EX", 60 * 86400); }
// Web Push (no packages): VAPID keys from env (VAPID_PRIVATE_JWK / VAPID_SUBJECT) or generated once and kept with the trips; subscriptions per trip code
const crypto = require("node:crypto");
const kv = {}; async function getKV(k) { if (!UP) return kv[k]; const v = await redis("GET", k); return v ? JSON.parse(v) : undefined; }
async function putKV(k, v, ttl) { if (!UP) { kv[k] = v; if (k === "vapid") { try { fs.writeFileSync(path.join(DIR, "vapid.json"), JSON.stringify(v)); } catch {} } return; } await redis("SET", k, JSON.stringify(v), ...(ttl ? ["EX", ttl] : [])); }
let VAPID = null;
async function vapid() { if (VAPID) return VAPID;
  if (process.env.VAPID_PRIVATE_JWK) { try { VAPID = { jwk: JSON.parse(process.env.VAPID_PRIVATE_JWK) }; } catch {} }
  if (!VAPID) { let saved = await getKV("vapid"); if (!saved && !UP) { try { saved = JSON.parse(fs.readFileSync(path.join(DIR, "vapid.json"), "utf8")); } catch {} }
    if (saved && saved.jwk) VAPID = saved; else { const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); VAPID = { jwk: privateKey.export({ format: "jwk" }) }; await putKV("vapid", VAPID); } }
  const j = VAPID.jwk; VAPID.pub = Buffer.concat([Buffer.from([4]), Buffer.from(j.x, "base64url"), Buffer.from(j.y, "base64url")]).toString("base64url");
  VAPID.key = crypto.createPrivateKey({ key: j, format: "jwk" }); VAPID.sub = process.env.VAPID_SUBJECT || "mailto:trip@example.com"; return VAPID; }
const b64u = b => Buffer.from(b).toString("base64url");
function vapidAuth(V, endpoint) { const aud = new URL(endpoint).origin, h = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" })), c = b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: V.sub }));
  const sig = crypto.sign("sha256", Buffer.from(h + "." + c), { key: V.key, dsaEncoding: "ieee-p1363" }); return `vapid t=${h}.${c}.${b64u(sig)}, k=${V.pub}`; }
function encryptPush(sub, text) {   // RFC 8291 aes128gcm
  const uaPub = Buffer.from(sub.keys.p256dh, "base64url"), auth = Buffer.from(sub.keys.auth, "base64url");
  const ecdh = crypto.createECDH("prime256v1"); const asPub = ecdh.generateKeys(); const shared = ecdh.computeSecret(uaPub); const salt = crypto.randomBytes(16);
  const hk = (saltB, ikm, info, len) => Buffer.from(crypto.hkdfSync("sha256", ikm, saltB, info, len));
  const prk = hk(auth, shared, Buffer.concat([Buffer.from("WebPush: info\0"), uaPub, asPub]), 32);
  const cek = hk(salt, prk, Buffer.from("Content-Encoding: aes128gcm\0"), 16), nonce = hk(salt, prk, Buffer.from("Content-Encoding: nonce\0"), 12);
  const c = crypto.createCipheriv("aes-128-gcm", cek, nonce); const ct = Buffer.concat([c.update(Buffer.concat([Buffer.from(text), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096); return Buffer.concat([salt, rs, Buffer.from([asPub.length]), asPub, ct]); }
async function sendPush(sub, payload) { const V = await vapid(); const body = encryptPush(sub, JSON.stringify(payload));
  const r = await fetch(sub.endpoint, { method: "POST", headers: { Authorization: vapidAuth(V, sub.endpoint), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "86400", Urgency: "high" }, body });
  return r.status; }
async function getPush(code) { return (await getKV("push:" + code)) || { subs: {} }; }
async function putPush(code, rec) { await putKV("push:" + code, rec, 180 * 86400); }
const pushHits = new Map();
async function notifyTrip(code, from, payload) {   // everyone on the trip except the sender; dead subscriptions are dropped
  const P = await getPush(code); let sent = 0, dropped = 0;
  await Promise.all(Object.entries(P.subs).map(async ([k, e]) => { if (e.name && e.name === from) return; try { const st = await sendPush(e.sub, payload); if (st === 404 || st === 410) { delete P.subs[k]; dropped++; } else if (st < 300) sent++; } catch {} }));
  if (dropped) await putPush(code, P); return { sent, dropped }; }
// Optional: AI itinerary. Any OpenAI-compatible API. Free option: Groq (console.groq.com → API key).
//   LLM_API_KEY=gsk_…   LLM_BASE_URL=https://api.groq.com/openai/v1 (default)   LLM_MODEL=llama-3.3-70b-versatile (default)
//   Gemini: LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai  LLM_MODEL=gemini-2.0-flash
const LLM_KEY = process.env.LLM_API_KEY || "", LLM_URL = (process.env.LLM_BASE_URL || "https://api.groq.com/openai/v1").replace(/\/$/, ""), LLM_MODEL = process.env.LLM_MODEL || "llama-3.3-70b-versatile";
const aiHits = new Map();                                 // ip → timestamps, 10 AI calls / 10 min
async function aiPlan(b) {
  const fixed = Math.max(0, Math.min(14, Number(b.days) || 0));          // 0 = no dates set: the model decides from the brief
  const daysRule = fixed ? `The trip is exactly ${fixed} day${fixed > 1 ? "s" : ""}; day is 1..${fixed} and EVERY day must have stops.` : `Work out the number of days from the brief ("3 days 2 nights" = 3 days; default 1 if nothing said; max 14), put it in "days", and give EVERY day stops.`;
  const sys = `You plan group trips and refine the plan over a conversation. Reply with JSON only, no prose, shape: {"days":3,"stops":[{"day":1,"time":"09:00","name":"...","note":"..."}],"budget":[{"name":"Accommodation (2 nights)","amount":120,"note":"hostel dorm"}],"pack":["..."]}.
Rules: ${daysRule} When the user asks for a change, keep everything they did not ask to change (same destination, same days, same stops) and return the FULL updated plan, not just the changed part. Never switch destination unless asked. 3-6 stops per day, realistic order and travel time, times in 24h "HH:MM". name = place or activity (short). note = one useful line: area, rough cost in RM per person, booking tip, or why. Include meals. Respect the brief (pace, budget, interests, who is going). budget = 5-10 lines of estimated cost PER PERSON in RM (number only) covering transport to/from, accommodation, food per day, entry fees, local transport, buffer; match the brief's budget level. pack = 8-15 items specific to this trip (skip obvious generic items only if the brief is very short). Use real places when the destination is known.`;
  const user = `Destination: ${b.to || "(see brief)"}\nDates: ${b.dates || "unknown"} (${fixed ? fixed + " day" + (fixed > 1 ? "s" : "") : "length: see brief"})\nGroup: ${b.people || "unknown"}\nBrief: ${String(b.brief || "").slice(0, 1500)}`;
  const hist = (Array.isArray(b.history) ? b.history : []).slice(-8).filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string").map(m => ({ role: m.role, content: m.content.slice(0, 6000) }));
  const cur = b.current ? `\nCurrent plan in the app (user may have edited it):\n${String(b.current).slice(0, 4000)}` : "";
  const msgs = [{ role: "system", content: sys }, ...(hist.length ? [{ role: "user", content: `Trip context:\n${user}` }, ...hist, { role: "user", content: (b.brief ? String(b.brief).slice(0, 1500) : "Update the plan.") + cur }] : [{ role: "user", content: user + cur }])];
  const r = await fetch(`${LLM_URL}/chat/completions`, { method: "POST", headers: { Authorization: "Bearer " + LLM_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ model: LLM_MODEL, temperature: 0.7, max_tokens: 4000, response_format: { type: "json_object" }, messages: msgs }) });
  if (!r.ok) throw new Error("llm " + r.status + " " + (await r.text()).slice(0, 200));
  const j = await r.json(); let txt = j.choices?.[0]?.message?.content || "";
  txt = txt.replace(/^```(?:json)?\s*|\s*```$/g, ""); const i = txt.indexOf("{"); if (i > 0) txt = txt.slice(i);
  const out = JSON.parse(txt);
  const days = fixed || Math.max(1, Math.min(14, Number(out.days) || Math.max(1, ...(Array.isArray(out.stops) ? out.stops : []).map(s => Number(s.day) || 1))));
  const stops = (Array.isArray(out.stops) ? out.stops : []).slice(0, 90).map(s => ({ day: Math.max(1, Math.min(days, Number(s.day) || 1)), time: /^\d{2}:\d{2}$/.test(s.time) ? s.time : "", name: String(s.name || "").slice(0, 80), note: String(s.note || "").slice(0, 160) })).filter(s => s.name);
  const pack = (Array.isArray(out.pack) ? out.pack : []).slice(0, 20).map(x => String(x).slice(0, 40)).filter(Boolean);
  const budget = (Array.isArray(out.budget) ? out.budget : []).slice(0, 15).map(x => ({ name: String(x.name || "").slice(0, 50), amount: Math.max(0, Math.round(Number(String(x.amount).replace(/[^\d.]/g, "")) * 100) / 100 || 0), note: String(x.note || "").slice(0, 80) })).filter(x => x.name && x.amount > 0);
  return { days, stops, budget, pack };
}
// Q&A about a trip: short answers grounded in the trip's own data
async function aiAsk(b) {
  const sys = `You are the travel assistant inside a group trip planner app used in Malaysia. Reply with JSON only: {"answer":"...","update_plan":true|false,"change_request":"..."}.
answer: brief and concrete (2-6 sentences or a short list), same language as the user. Use the TRIP DATA below for anything about their plan, people, money, budget or packing; do arithmetic carefully and show the numbers. For places, food, transport, weather patterns and tips use general knowledge of the destination and say what should be double-checked (hours, prices). Currency RM. Never invent bookings or trip facts not in the data.
update_plan: true ONLY when the user asks to change the itinerary / stops / days / budget / pack list (add, remove, move, replace, make it cheaper, add a beach day, etc.). Questions, opinions and explanations are false. When true, put in change_request a precise one-paragraph instruction for the planner describing exactly what to change (keep everything else as is), and in answer say briefly what you are proposing (the app will show the new plan for approval). When false, change_request is "".
TRIP DATA:
${String(b.trip || "").slice(0, 6000)}`;
  const hist = (Array.isArray(b.history) ? b.history : []).slice(-10).filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string").map(m => ({ role: m.role, content: m.content.slice(0, 2000) }));
  const r = await fetch(`${LLM_URL}/chat/completions`, { method: "POST", headers: { Authorization: "Bearer " + LLM_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ model: LLM_MODEL, temperature: 0.4, max_tokens: 800, response_format: { type: "json_object" }, messages: [{ role: "system", content: sys }, ...hist, { role: "user", content: String(b.question || "").slice(0, 1500) }] }) });
  if (!r.ok) throw new Error("llm " + r.status + " " + (await r.text()).slice(0, 200));
  const j = await r.json(); let txt = (j.choices?.[0]?.message?.content || "").trim(); txt = txt.replace(/^```(?:json)?\s*|\s*```$/g, "");
  let o; try { o = JSON.parse(txt); } catch { return { answer: txt.slice(0, 4000), update_plan: false, change_request: "" }; }   // model ignored JSON: treat as plain answer
  return { answer: String(o.answer || "").slice(0, 4000), update_plan: !!o.update_plan && !!o.change_request, change_request: String(o.change_request || "").slice(0, 1500) };
}
// Bookings: pull flight / hotel / train / ticket details out of pasted confirmation text or a photo of it
async function aiBooking(b) {
  const sys = `You extract travel bookings from confirmation emails, SMS, PDFs or photos of tickets. Reply with JSON only: {"bookings":[{"type":"flight|hotel|train|bus|ferry|car|activity|other","title":"...","ref":"...","start":"YYYY-MM-DDTHH:MM","end":"YYYY-MM-DDTHH:MM","from":"...","to":"...","address":"...","note":"..."}]}.
Rules: one entry per segment (an outbound and a return flight are two entries; a hotel stay is one entry with start = check-in, end = check-out). title: short, e.g. "AirAsia X D7 522 KUL → HND" or "APA Hotel Shinjuku". ref: booking/PNR/confirmation number, "" if none. start/end: local date-time; if the time is unknown use "YYYY-MM-DD"; if the year is missing assume the trip dates given. from/to: airports or stations for transport, "" otherwise. address: full street address for hotels/venues if present. note: one short line (terminal, seat, baggage, check-in time, cost with currency). Never invent values: use "" when not in the text. Empty array if there is no booking.`;
  const content = [{ type: "text", text: `Trip dates: ${b.dates || "unknown"}\n\n${String(b.text || "").slice(0, 8000) || "(see image)"}` }];
  if (typeof b.image === "string" && /^data:image\/(png|jpe?g|webp);base64,/.test(b.image) && b.image.length < 2_800_000) content.push({ type: "image_url", image_url: { url: b.image } });
  const r = await fetch(`${LLM_URL}/chat/completions`, { method: "POST", headers: { Authorization: "Bearer " + LLM_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ model: LLM_MODEL, temperature: 0.1, max_tokens: 1500, response_format: { type: "json_object" }, messages: [{ role: "system", content: sys }, { role: "user", content }] }) });
  if (!r.ok) throw new Error("llm " + r.status + " " + (await r.text()).slice(0, 200));
  const j = await r.json(); let txt = (j.choices?.[0]?.message?.content || "").trim(); txt = txt.replace(/^```(?:json)?\s*|\s*```$/g, ""); const i = txt.indexOf("{"); if (i > 0) txt = txt.slice(i);
  const o = JSON.parse(txt); const T = new Set(["flight", "hotel", "train", "bus", "ferry", "car", "activity", "other"]), dt = v => /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2})?$/.test(v) ? v : "";
  return { bookings: (Array.isArray(o.bookings) ? o.bookings : []).slice(0, 12).map(x => ({ type: T.has(x.type) ? x.type : "other", title: String(x.title || "").slice(0, 80), ref: String(x.ref || "").slice(0, 40), start: dt(String(x.start || "")), end: dt(String(x.end || "")), from: String(x.from || "").slice(0, 60), to: String(x.to || "").slice(0, 60), address: String(x.address || "").slice(0, 160), note: String(x.note || "").slice(0, 120) })).filter(x => x.title) };
}
// Point & ask: a photo of a menu, sign, ticket machine, product or notice → what it says and what to do
async function aiLens(b) {
  const sys = `You are a travel lens. The traveller points their phone camera at something while abroad: a menu, a sign, a ticket or vending machine, a product label, a timetable, a notice. Reply with JSON only:
{"kind":"menu|sign|machine|product|ticket|timetable|notice|other","title":"3-6 word label of what this is","english":"plain English of the important text (translate; keep it short, bullet-ish lines separated by \\n)","answer":"what the traveller needs to know, 2-6 short lines separated by \\n: what it is, how to use it or what to pick, warnings (allergens, no-photo, cash only, last order), and if they asked a question, the answer first","prices":[{"item":"as printed","local":"¥980","home":"≈ RM 29"}]}.
Rules: prices: only when prices are visible, max 12, convert to the home currency with an approximate current rate and say ≈. If the photo is unreadable or not travel-related, say so in answer and leave the rest empty. Never invent text that is not in the photo.`;
  const content = [{ type: "text", text: `Where: ${b.city || "?"}, ${b.country || "?"}. Local currency ${b.cur || "?"}, home currency MYR.${b.question ? `\nTraveller asks: ${String(b.question).slice(0, 300)}` : ""}` }];
  if (typeof b.image === "string" && /^data:image\/(png|jpe?g|webp);base64,/.test(b.image) && b.image.length < 2_800_000) content.push({ type: "image_url", image_url: { url: b.image } }); else throw new Error("no image");
  const r = await fetch(`${LLM_URL}/chat/completions`, { method: "POST", headers: { Authorization: "Bearer " + LLM_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ model: LLM_MODEL, temperature: 0.2, max_tokens: 1200, response_format: { type: "json_object" }, messages: [{ role: "system", content: sys }, { role: "user", content }] }) });
  if (!r.ok) throw new Error("llm " + r.status + " " + (await r.text()).slice(0, 200));
  const j = await r.json(); let txt = (j.choices?.[0]?.message?.content || "").trim(); txt = txt.replace(/^```(?:json)?\s*|\s*```$/g, ""); const i = txt.indexOf("{"); if (i > 0) txt = txt.slice(i);
  const o = JSON.parse(txt); const str = (v, n) => String(v ?? "").slice(0, n);
  return { kind: str(o.kind, 12), title: str(o.title, 60), english: str(o.english, 1500), answer: str(o.answer, 1500), prices: (Array.isArray(o.prices) ? o.prices : []).slice(0, 12).map(x => ({ item: str(x && x.item, 50), local: str(x && x.local, 20), home: str(x && x.home, 20) })).filter(x => x.item) };
}
// Receipt photo → one expense line
async function aiReceipt(b) {
  const sys = `You read photos of receipts, bills and payment screenshots for a group travel expense tracker. Reply with JSON only: {"name":"...","amount":123.45,"currency":"JPY","date":"YYYY-MM-DD","note":"...","items":[{"name":"...","amount":12.5}]}.
name: short, what and where ("Ichiran Ramen Shinjuku", "7-Eleven snacks", "JR ticket"). amount: the TOTAL paid, number only. items: the individual lines on the bill as printed (dish, drink, product), each with its line amount (quantity already multiplied; a line "2x Gyoza 600" is one item "Gyoza x2" 1200); leave out subtotal, tax, service charge, discount and total lines; [] if the bill has no item lines or they are unreadable. currency: ISO code read from the receipt (¥ = JPY, RM = MYR, ฿ = THB, S$ = SGD, ₩ = KRW, $ in Japan is still JPY unless clearly USD); "" if unsure. date: "" if not visible. note: one short line (items count, payment method, tip) or "". If it is not a receipt, return {"name":"","amount":0,"currency":"","date":"","note":"not a receipt"}.`;
  const content = [{ type: "text", text: `Trip local currency: ${b.cur || "unknown"}. Home currency MYR.` }];
  if (typeof b.image === "string" && /^data:image\/(png|jpe?g|webp);base64,/.test(b.image) && b.image.length < 2_800_000) content.push({ type: "image_url", image_url: { url: b.image } }); else throw new Error("no image");
  const r = await fetch(`${LLM_URL}/chat/completions`, { method: "POST", headers: { Authorization: "Bearer " + LLM_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ model: LLM_MODEL, temperature: 0.1, max_tokens: 1200, response_format: { type: "json_object" }, messages: [{ role: "system", content: sys }, { role: "user", content }] }) });
  if (!r.ok) throw new Error("llm " + r.status + " " + (await r.text()).slice(0, 200));
  const j = await r.json(); let txt = (j.choices?.[0]?.message?.content || "").trim(); txt = txt.replace(/^```(?:json)?\s*|\s*```$/g, ""); const i = txt.indexOf("{"); if (i > 0) txt = txt.slice(i);
  const o = JSON.parse(txt);
  const num = v => Math.max(0, Math.round(Number(String(v ?? "").replace(/[^\d.]/g, "")) * 100) / 100 || 0);
  const items = (Array.isArray(o.items) ? o.items : []).map(x => ({ name: String(x && x.name || "").slice(0, 50), amount: num(x && x.amount) })).filter(x => x.name && x.amount > 0).slice(0, 40);
  return { items, name: String(o.name || "").slice(0, 60), amount: Math.max(0, Math.round(Number(String(o.amount).replace(/[^\d.]/g, "")) * 100) / 100 || 0), currency: /^[A-Z]{3}$/.test(o.currency) ? o.currency : "", date: /^\d{4}-\d{2}-\d{2}$/.test(o.date) ? o.date : "", note: String(o.note || "").slice(0, 80) };
}
const MAX = 200 * 1024;                                   // one trip at most 200 KB
const hits = new Map();                                   // ip → timestamps, 120/min
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,PUT,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type", "Cache-Control": "no-store" };
const json = (res, code, o) => { res.writeHead(code, { ...CORS, "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };

http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") { res.writeHead(204, CORS); return res.end(); }
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress, now = Date.now();
  const h = (hits.get(ip) || []).filter(x => x > now - 60000); h.push(now); hits.set(ip, h); if (h.length > 120) return json(res, 429, { error: "slow down" });
  if (req.url === "/ai/ask" && req.method === "POST") {
    if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server (LLM_API_KEY missing)" });
    const ah = (aiHits.get(ip) || []).filter(x => x > now - 600000); ah.push(now); aiHits.set(ip, ah); if (ah.length > 30) return json(res, 429, { error: "Too many AI requests, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 60000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    if (!b.question || !String(b.question).trim()) return json(res, 400, { error: "empty question" });
    try { return json(res, 200, await aiAsk(b)); } catch (e) { console.error("ai ask:", e.message); return json(res, 502, { error: "AI failed, try again" }); }
  }
  if (req.url === "/ai/lens" && req.method === "POST") {
    if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server (LLM_API_KEY missing)" });
    const ah = (aiHits.get(ip) || []).filter(x => x > now - 600000); ah.push(now); aiHits.set(ip, ah); if (ah.length > 30) return json(res, 429, { error: "Too many AI requests, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 3_000_000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    try { return json(res, 200, await aiLens(b)); } catch (e) { console.error("ai lens:", e.message); return json(res, 502, { error: "Couldn't read the photo, try again with better light" }); }
  }
  if (req.url === "/ai/receipt" && req.method === "POST") {
    if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server (LLM_API_KEY missing)" });
    const ah = (aiHits.get(ip) || []).filter(x => x > now - 600000); ah.push(now); aiHits.set(ip, ah); if (ah.length > 30) return json(res, 429, { error: "Too many AI requests, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 3_000_000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    try { return json(res, 200, await aiReceipt(b)); } catch (e) { console.error("ai receipt:", e.message); return json(res, 502, { error: "Couldn't read the receipt, try again" }); }
  }
  if (req.url === "/ai/booking" && req.method === "POST") {
    if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server (LLM_API_KEY missing)" });
    const ah = (aiHits.get(ip) || []).filter(x => x > now - 600000); ah.push(now); aiHits.set(ip, ah); if (ah.length > 30) return json(res, 429, { error: "Too many AI requests, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 3_000_000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    if (!(b.text && String(b.text).trim()) && !b.image) return json(res, 400, { error: "paste the confirmation or attach a photo" });
    try { return json(res, 200, await aiBooking(b)); } catch (e) { console.error("ai booking:", e.message); return json(res, 502, { error: "AI failed, try again" }); }
  }
  if (req.url === "/ai/plan" && req.method === "POST") {
    if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server (LLM_API_KEY missing)" });
    const ah = (aiHits.get(ip) || []).filter(x => x > now - 600000); ah.push(now); aiHits.set(ip, ah); if (ah.length > 30) return json(res, 429, { error: "Too many AI requests, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 60000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    try { return json(res, 200, await aiPlan(b)); } catch (e) { console.error("ai:", e.message); return json(res, 502, { error: "AI failed, try again" }); }
  }
  if (req.url.startsWith("/gmail-script") && req.method === "GET") {   // the Apps Script with this trip's code filled in (copied from the app)
    const q = new URL(req.url, "http://x").searchParams, c = String(q.get("code") || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 32), n = String(q.get("name") || "").replace(/["\\\n]/g, "").slice(0, 40);
    let src; try { src = require("fs").readFileSync(require("path").join(__dirname, "scripts", "gmail-to-trip.gs"), "utf8"); } catch { return json(res, 404, { error: "script missing" }); }
    src = src.replace('"PASTE-TRIP-CODE"', JSON.stringify(c || "PASTE-TRIP-CODE")).replace('const YOUR_NAME = "Zac";', `const YOUR_NAME = ${JSON.stringify(n || "Me")};`);
    res.writeHead(200, { ...CORS, "Content-Type": "text/plain; charset=utf-8" }); return res.end(src);
  }
  const im = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})\/inbox$/);
  if (im) {
    const code = im[1];
    try {
      if (req.method === "GET") { const I = await getInbox(code); return json(res, 200, { items: I.items }); }
      let body = ""; req.on("data", c => { body += c; if (body.length > 400_000) req.destroy(); }); await new Promise(r => req.on("end", r));
      let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
      const I = await getInbox(code); I.items = I.items || []; I.seen = I.seen || [];
      if (req.method === "PUT") {   // the app took or ignored items
        const drop = new Set((b.dismiss || []).map(String)); I.items = I.items.filter(x => !drop.has(x.id)); await putInbox(code, I); return json(res, 200, { items: I.items });
      }
      if (req.method !== "POST") return json(res, 405, { error: "method" });
      if (!LLM_KEY) return json(res, 503, { error: "AI not set up on this server" });
      const mails = Array.isArray(b.mails) ? b.mails.slice(0, 10) : []; let found = 0, skipped = 0;
      for (const m of mails) {
        const id = String(m.id || "").slice(0, 80); if (!id || I.seen.includes(id)) { skipped++; continue; }
        I.seen.push(id); if (I.seen.length > 500) I.seen = I.seen.slice(-500);
        const text = `From: ${String(m.from || "").slice(0, 200)}\nSubject: ${String(m.subject || "").slice(0, 300)}\nDate: ${String(m.date || "").slice(0, 60)}\n\n${String(m.text || "").slice(0, 8000)}`;
        try { const r = await aiBooking({ text, dates: b.dates || "" }); for (const bk of (r.bookings || []).slice(0, 6)) { I.items.push({ ...bk, id: id + ":" + I.items.length + ":" + Math.random().toString(36).slice(2, 6), mail: { subject: String(m.subject || "").slice(0, 120), from: String(m.from || "").slice(0, 80), by: String(b.who || "").slice(0, 40) }, at: now }); found++; } }
        catch (e) { console.error("inbox ai:", e.message); }
      }
      I.items = I.items.slice(-60); await putInbox(code, I);
      return json(res, 200, { found, skipped, pending: I.items.length });
    } catch (e) { return json(res, 500, { error: "storage" }); }
  }
  if (req.url === "/push/key" && req.method === "GET") { try { const V = await vapid(); return json(res, 200, { key: V.pub }); } catch (e) { console.error("vapid:", e.message); return json(res, 500, { error: "push keys" }); } }
  const mp = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})\/push$/);
  if (mp && (req.method === "PUT" || req.method === "DELETE")) {
    let body = ""; req.on("data", c => { body += c; if (body.length > 8000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body || "{}"); } catch { return json(res, 400, { error: "bad json" }); }
    const sub = b.sub; if (!sub || typeof sub.endpoint !== "string" || !/^https:\/\//.test(sub.endpoint)) return json(res, 400, { error: "no subscription" });
    const key = crypto.createHash("sha1").update(sub.endpoint).digest("hex").slice(0, 16); const P = await getPush(mp[1]);
    if (req.method === "DELETE") { delete P.subs[key]; await putPush(mp[1], P); return json(res, 200, { ok: true, count: Object.keys(P.subs).length }); }
    if (!sub.keys || !sub.keys.p256dh || !sub.keys.auth) return json(res, 400, { error: "no keys" });
    if (Object.keys(P.subs).length > 40 && !P.subs[key]) return json(res, 400, { error: "too many devices" });
    P.subs[key] = { name: String(b.name || "").slice(0, 40), sub: { endpoint: sub.endpoint, keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) } }, at: now }; await putPush(mp[1], P);
    return json(res, 200, { ok: true, count: Object.keys(P.subs).length }); }
  const mn = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})\/notify$/);
  if (mn && req.method === "POST") {
    const ph = (pushHits.get(ip) || []).filter(x => x > now - 600000); ph.push(now); pushHits.set(ip, ph); if (ph.length > 30) return json(res, 429, { error: "Too many nudges, try again in a few minutes" });
    let body = ""; req.on("data", c => { body += c; if (body.length > 4000) req.destroy(); }); await new Promise(r => req.on("end", r));
    let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
    const text = String(b.body || "").trim().slice(0, 200); if (!text) return json(res, 400, { error: "empty message" });
    try { const r = await notifyTrip(mn[1], String(b.from || "").slice(0, 40), { title: String(b.title || "Trip").slice(0, 60), body: text, url: String(b.url || "").slice(0, 200), tag: String(b.tag || "nudge").slice(0, 30) }); return json(res, 200, r); }
    catch (e) { console.error("notify:", e.message); return json(res, 502, { error: "push failed" }); } }
  const lm = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})\/loc$/);
  if (lm) {
    const code = lm[1], num = v => (Number.isFinite(+v) ? +v : null);
    try {
      if (req.method === "GET") return json(res, 200, await getLoc(code));
      if (req.method !== "PUT") return json(res, 405, { error: "method" });
      let body = ""; req.on("data", c => { body += c; if (body.length > 4000) req.destroy(); }); await new Promise(r => req.on("end", r));
      let b; try { b = JSON.parse(body); } catch { return json(res, 400, { error: "bad json" }); }
      const L = await getLoc(code); L.people = L.people || {};
      const name = String(b.name || "").slice(0, 40);
      if (name && num(b.lat) != null && num(b.lon) != null) L.people[name] = { lat: +(+b.lat).toFixed(5), lon: +(+b.lon).toFixed(5), acc: Math.round(num(b.acc) || 0), at: now };
      if (name && b.stop) delete L.people[name];
      if ("meet" in b) L.meet = b.meet && num(b.meet.lat) != null && num(b.meet.lon) != null ? { lat: +(+b.meet.lat).toFixed(5), lon: +(+b.meet.lon).toFixed(5), label: String(b.meet.label || "").slice(0, 60), by: name, at: now } : null;
      for (const k in L.people) if (now - L.people[k].at > 12 * 3600000) delete L.people[k];   // a pin older than 12 h is noise
      if (Object.keys(L.people).length > 30) return json(res, 400, { error: "too many people" });
      if ("meet" in b && L.meet) notifyTrip(code, name, { title: "📌 Meet point", body: `${name || "Someone"} set a meet point${L.meet.label ? ": " + L.meet.label : ""}`, url: "#" + code, tag: "meet" }).catch(() => {});
      await putLoc(code, L); return json(res, 200, L);
    } catch (e) { return json(res, 500, { error: "storage" }); }
  }
  const m = req.url.match(/^\/t\/([A-Za-z0-9_-]{6,32})$/);
  if (!m) { if (req.url === "/") return json(res, 200, { ok: true, storage: UP ? "upstash" : "file", ai: !!LLM_KEY }); return json(res, 404, { error: "not found" }); }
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
