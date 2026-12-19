// Server voor SkiTrack Pro. Start met: npm install && npm start
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const HTML = path.join(__dirname, 'SkiTrack-Pro.html');

let db = { groups: {}, board: {} };
let dataLoaded = false;
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA, 'utf8'))); dataLoaded = true; } catch {}
let dirty = false;
db.secrets = db.secrets || {}; db.dms = db.dms || {};
const dmSocks = new Map();
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const isMember = uid => Object.values(db.groups).some(g => g.members[uid]);
function secretOk(uid, sec) {           // hoort dit uid bij dit apparaat?
  sec = String(sec || ''); if (!uid || sec.length < 16) return false;
  const ss = sessionFor(sec); if (ss) return ss.uid === uid;
  const h = sha(sec);
  if (db.secrets[uid]) return db.secrets[uid] === h;
  if (!isMember(uid)) return false;
  db.secrets[uid] = h; dirty = true; return true;
}
const bind = (req, uid) => { const sec = String(req.headers['x-st-secret'] || ''); if (sessionFor(sec)) return; if (uid && sec.length >= 16 && !db.secrets[uid]) { db.secrets[uid] = sha(sec); dirty = true; } };
db.sessions = db.sessions || {}; db.accounts = db.accounts || {}; db.uidOwner = db.uidOwner || {};
const DAYS90 = 90 * 864e5;
db.revoked = db.revoked || {}; db.gone = db.gone || {};
const SECRET = process.env.SESSION_SECRET || (db.sessionSecret = db.sessionSecret || crypto.randomBytes(32).toString('hex'));
const mac = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
function makeToken(acc, key) {          // ondertekende sessie: blijft geldig, ook als de server data verliest
  const p = Buffer.from(JSON.stringify({ u: acc.uid, k: key, n: acc.name, p: acc.provider, i: Date.now(), e: Date.now() + DAYS90 })).toString('base64url');
  return 's_' + p + '.' + mac(p);
}
function parseToken(tok) {
  tok = String(tok || ''); if (!tok.startsWith('s_')) return null;
  const [p, m] = tok.slice(2).split('.'); if (!p || !m) return null;
  const want = mac(p); if (m.length !== want.length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(want))) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url')); return d.e > Date.now() ? d : null; } catch { return null; }
}
function sessionFor(sec) {
  sec = String(sec || ''); if (sec.length < 16) return null;
  const k = sha(sec); let s = db.sessions[k];
  if (s) { if (s.exp < Date.now()) { delete db.sessions[k]; return null; } return s; }
  if (db.revoked[k]) return null;
  const d = parseToken(sec); if (!d || (db.gone[d.u] && d.i <= db.gone[d.u])) return null;
  if (!db.accounts[d.k]) { db.accounts[d.k] = { uid: d.u, provider: d.p, name: d.n, email: '', created: Date.now() }; db.uidOwner[d.u] = d.k; }
  s = db.sessions[k] = { uid: d.u, exp: d.e, iat: d.i, key: d.k }; dirty = true; return s;
}
const jwksCache = {};
async function getJwks(url, force) {
  const c = jwksCache[url]; if (c && !force && Date.now() - c.t < 36e5) return c.k;
  const j = await (await fetch(url)).json(); jwksCache[url] = { t: Date.now(), k: j.keys || [] }; return jwksCache[url].k;
}
async function verifyIdToken(tok, { jwksUrl, issuers, aud }) {   // controleert handtekening van Google/Apple
  const [h, p, sig] = String(tok || '').split('.'); if (!sig) throw new Error('token');
  const head = JSON.parse(Buffer.from(h, 'base64url')), pay = JSON.parse(Buffer.from(p, 'base64url'));
  if (head.alg !== 'RS256') throw new Error('alg');
  let jwk = (await getJwks(jwksUrl)).find(k => k.kid === head.kid);
  if (!jwk) jwk = (await getJwks(jwksUrl, true)).find(k => k.kid === head.kid);
  if (!jwk) throw new Error('kid');
  if (!crypto.verify('RSA-SHA256', Buffer.from(h + '.' + p), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(sig, 'base64url'))) throw new Error('sig');
  const audOk = Array.isArray(pay.aud) ? pay.aud.includes(aud) : pay.aud === aud;
  if (!issuers.includes(pay.iss) || !audOk || !(pay.exp * 1000 > Date.now()) || !pay.sub) throw new Error('claims');
  return pay;
}
const AUTH = () => ({
  google: { id: process.env.GOOGLE_CLIENT_ID, url: process.env.GOOGLE_JWKS_URL || 'https://www.googleapis.com/oauth2/v3/certs', iss: ['https://accounts.google.com', 'accounts.google.com'] },
  apple: { id: process.env.APPLE_CLIENT_ID, url: process.env.APPLE_JWKS_URL || 'https://appleid.apple.com/auth/keys', iss: ['https://appleid.apple.com'] }
});
const publicUser = uid => { const a = db.accounts[db.uidOwner[uid]]; return a ? { uid, name: a.name, provider: a.provider } : null; };
const groupsOf = uid => Object.values(db.groups).filter(g => g.members[uid]).map(g => ({ code: g.code, name: g.name }));
function deleteAccount(uid) {            // wist het account en alle bijbehorende gegevens
  for (const g of Object.values(db.groups)) {
    if (g.members[uid]) { delete g.members[uid]; broadcast(g.code, { type: 'member_left', code: g.code, uid }); }
    g.messages = g.messages.filter(m => m.uid !== uid);
    if (!Object.keys(g.members).length) { delete db.groups[g.code]; subs.delete(g.code); }
  }
  for (const [k, t] of Object.entries(db.dms)) if (t.a === uid || t.b === uid) delete db.dms[k];
  delete db.board[uid]; delete db.secrets[uid];
  for (const [k, s] of Object.entries(db.sessions)) if (s.uid === uid) delete db.sessions[k];
  const ak = db.uidOwner[uid]; if (ak) { delete db.accounts[ak]; delete db.uidOwner[uid]; }
  db.gone[uid] = Date.now();
  for (const s of dmSocks.get(uid) || []) s.close(); dmSocks.delete(uid);
  dirty = true;
}
const shared = (a, b) => Object.values(db.groups).some(g => g.members[a] && g.members[b]);
const dmKey = (a, b) => [a, b].sort().join('~');

setInterval(() => { if (dirty) { dirty = false; fs.writeFile(DATA, JSON.stringify(db), () => {}); } }, 5000);

const subs = new Map(); // groepscode -> Set van sockets
const json = (res, code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
const readBody = req => new Promise(r => {
  let b = ''; req.on('data', c => { b += c; if (b.length > 1e5) req.destroy(); });
  req.on('end', () => { try { r(JSON.parse(b || '{}')); } catch { r({}); } });
});
const str = (v, n) => String(v ?? '').trim().slice(0, n);
const norm = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const newCode = () => { const a = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; let c; do { c = Array.from({ length: 6 }, () => a[crypto.randomInt(a.length)]).join(''); } while (db.groups[c]); return c; };
const num = v => (typeof v === 'number' && isFinite(v) ? v : null);

function member(g, uid, name, mode) {
  const m = g.members[uid] || { uid, lat: null, lon: null, alt: null, speed: 0, state: 'idle', topSpeed: 0, distance: 0, verticalDown: 0, runs: 0, sharingLocation: false };
  m.name = str(name, 30) || m.name || 'Skiër';
  m.mode = mode === 'snowboard' ? 'snowboard' : 'ski';
  m.updatedAt = Date.now();
  g.members[uid] = m; dirty = true;
  return m;
}
function send(ws, o) { if (ws.readyState === 1) ws.send(JSON.stringify(o)); }
function broadcast(code, o, except) { for (const ws of subs.get(code) || []) if (ws !== except) send(ws, o); }

process.on('uncaughtException', e => console.error('uncaught', e));
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'), p = url.pathname;
  try {
    if (req.method === 'GET' && (p === '/' || p === '/SkiTrack-Pro.html')) {
      if (!fs.existsSync(HTML)) { res.writeHead(404); return res.end('Not found'); }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return fs.createReadStream(HTML).pipe(res);
    }
    const ST = { '/manifest.webmanifest': 'application/manifest+json', '/sw.js': 'text/javascript', '/icon-192.png': 'image/png', '/icon-512.png': 'image/png', '/apple-touch-icon.png': 'image/png' };
    if (req.method === 'GET' && ST[p]) { if (!fs.existsSync(path.join(__dirname, p.slice(1)))) { res.writeHead(404); return res.end('Not found'); } res.writeHead(200, { 'content-type': ST[p], 'cache-control': 'no-cache' }); return fs.createReadStream(path.join(__dirname, p.slice(1))).pipe(res); }
    if (p === '/.well-known/apple-developer-domain-association.txt' && req.method === 'GET') {
      const f = path.join(__dirname, 'apple-developer-domain-association.txt');
      if (fs.existsSync(f)) { res.writeHead(200, { 'content-type': 'text/plain' }); return fs.createReadStream(f).pipe(res); }
    }
    if (p === '/download/SkiTrack-Pro.html' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-disposition': 'attachment; filename="SkiTrack-Pro.html"' }); return fs.createReadStream(HTML).pipe(res);
    }
    if (p === '/setup' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(`<!doctype html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Inloggen instellen</title>
<style>:root{color-scheme:light dark;--bg:#fff;--tx:#101c27;--mu:#5e6e7c;--ln:#d9e0e6;--ok:#15803d;--no:#d33}@media(prefers-color-scheme:dark){:root{--bg:#0b141c;--tx:#eaf1f6;--mu:#8da0b0;--ln:#24323d;--ok:#4ade80;--no:#ff6b6b}}
body{font:16px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--tx);max-width:640px;margin:0 auto;padding:24px 18px 60px}h1{font-size:1.7rem;margin:0 0 4px}h2{margin:28px 0 6px}li{margin:6px 0}.mu{color:var(--mu)}
code{background:var(--ln);padding:2px 6px;border-radius:6px;word-break:break-all}.st{font-weight:700}.ok{color:var(--ok)}.no{color:var(--no)}section{border-top:1px solid var(--ln);margin-top:20px}</style></head><body>
<h1>Inloggen instellen</h1><p class="mu">Voor inloggen met Google en Apple heb je zelf een sleutel (Client-ID) nodig. Die kan alleen jij aanmaken. Het kost ongeveer 10 minuten voor Google.</p>
<p>Google: <span class="st" id="sg">…</span><br>Apple: <span class="st" id="sa">…</span><br>Blijven ingelogd na herstart: <span class="st" id="sl">…</span><br>Opslag van groepen en berichten: <span class="st" id="so">…</span></p>
<section><h2>Ingelogd blijven</h2><p class="mu">Railway wist bestanden bij elke nieuwe uitrol of herstart. Zonder deze twee stappen moet je dan opnieuw inloggen.</p><ol>
<li><b>Blijven ingelogd:</b> maak in Railway bij Variables <code>SESSION_SECRET</code> aan met een lange willekeurige tekst. <button id="gk">Maak een sleutel</button> <code id="kv"></code> Kopieer de tekst naar Railway. Deel hem met niemand.</li>
<li><b>Groepen en berichten bewaren:</b> klik in Railway op <b>Add</b>, dan <b>Volume</b>, met als pad <code>/data</code>. Maak daarna de variabele <code>DATA_FILE</code> met de waarde <code>/data/data.json</code>.</li></ol></section>
<section><h2>Google (gratis)</h2><ol>
<li>Ga naar <b>console.cloud.google.com</b> en maak een project.</li>
<li>Open <b>APIs en services</b>, dan <b>OAuth-toestemmingsscherm</b>. Kies <b>Extern</b>, vul een appnaam en je e-mailadres in en sla op. Zet de app daarna op <b>In productie</b>. Staat hij op "Testen", dan kunnen alleen vooraf toegevoegde testgebruikers inloggen.</li>
<li>Ga naar <b>Inloggegevens</b>, dan <b>Inloggegevens maken</b>, dan <b>OAuth-client-ID</b>. Kies het type <b>Webtoepassing</b>.</li>
<li>Voeg bij <b>Geautoriseerde JavaScript-bronnen</b> dit adres toe: <code data-o></code></li>
<li>Kopieer de Client-ID (eindigt op <code>.apps.googleusercontent.com</code>).</li>
<li>Ga in Railway naar je Skitrack-service, dan <b>Variables</b>, en maak <code>GOOGLE_CLIENT_ID</code> aan met die waarde. Railway start zelf opnieuw op.</li></ol></section>
<section><h2>Apple (betaald account nodig)</h2><p class="mu">Hiervoor is het Apple Developer Program nodig (ongeveer €99 per jaar). Zonder dat account kun je Apple niet instellen.</p><ol>
<li>Ga naar <b>developer.apple.com</b>, dan <b>Certificates, Identifiers &amp; Profiles</b>, dan <b>Identifiers</b>. Maak een App ID met <b>Sign in with Apple</b> aan.</li>
<li>Maak een <b>Services ID</b> aan (bijvoorbeeld <code>nl.jouwnaam.skitrack.web</code>), zet <b>Sign in with Apple</b> aan en kies <b>Configure</b>. Domein: <code data-h></code> en Return URL: <code data-o2></code></li>
<li>Download het domeinverificatiebestand van Apple. Zet het naast server.js in GitHub met de naam <code>apple-developer-domain-association.txt</code> en klik in Apple op <b>Verify</b>.</li>
<li>Zet in Railway bij Variables <code>APPLE_CLIENT_ID</code> met je Services ID als waarde.</li></ol></section>
<script>const o=location.origin;document.querySelectorAll('[data-o]').forEach(e=>e.textContent=o);document.querySelectorAll('[data-o2]').forEach(e=>e.textContent=o+'/');document.querySelectorAll('[data-h]').forEach(e=>e.textContent=location.host);
document.getElementById('gk').onclick=()=>{const a=new Uint8Array(32);crypto.getRandomValues(a);document.getElementById('kv').textContent=[...a].map(b=>b.toString(16).padStart(2,'0')).join('')};
fetch('/api/auth/config').then(r=>r.json()).then(c=>{for(const [id,v] of [['sg',c.google],['sa',c.apple],['sl',c.secret],['so',c.persisted]]){const e=document.getElementById(id);e.textContent=v?(id=='so'?'bewezen (data bleef bewaard)':'ingesteld'):(id=='so'?'nog niet bewezen':'nog niet ingesteld');e.className='st '+(v?'ok':'no')}}).catch(()=>{});</script></body></html>`);
    }
    if (!p.startsWith('/api/')) { res.writeHead(404); return res.end(); }
    if (p === '/api/health') return json(res, 200, { ok: true });
    if (p === '/api/weather') return json(res, 404, { error: 'gebruik Open-Meteo' });

    if (p === '/api/auth/config') { const c = AUTH(); return json(res, 200, { google: c.google.id || null, apple: c.apple.id || null, secret: !!process.env.SESSION_SECRET, persisted: dataLoaded }); }
    if (p === '/api/auth/me') {
      const s = sessionFor(req.headers['x-st-secret']); if (!s) return json(res, 401, { error: 'Niet ingelogd' });
      s.exp = Date.now() + DAYS90; dirty = true;
      let token; if (Date.now() - (s.iat || 0) > 7 * 864e5 && s.key && db.accounts[s.key]) { token = makeToken(db.accounts[s.key], s.key); db.sessions[sha(token)] = { uid: s.uid, exp: Date.now() + DAYS90, iat: Date.now(), key: s.key }; }
      return json(res, 200, { user: publicUser(s.uid), groups: groupsOf(s.uid), token });
    }
    if (p === '/api/auth/delete' && req.method === 'POST') {
      const s = sessionFor(req.headers['x-st-secret']); if (!s) return json(res, 401, { error: 'Niet ingelogd' });
      deleteAccount(s.uid); return json(res, 200, { ok: true });
    }
    if (p === '/api/auth/logout' && req.method === 'POST') { { const k = sha(req.headers['x-st-secret'] || ''); delete db.sessions[k]; db.revoked[k] = Date.now() + DAYS90; } dirty = true; return json(res, 200, { ok: true }); }
    if (p === '/api/auth/login' && req.method === 'POST') {
      const b = await readBody(req), prov = b.provider === 'apple' ? 'apple' : b.provider === 'google' ? 'google' : null, cfg = prov && AUTH()[prov];
      if (!cfg || !cfg.id) return json(res, 400, { error: 'Deze inlogmethode is niet ingesteld op de server' });
      let pay; try { pay = await verifyIdToken(b.credential, { jwksUrl: cfg.url, issuers: cfg.iss, aud: cfg.id }); } catch (e) { return json(res, 401, { error: 'Inloggen mislukt' }); }
      const key = prov + ':' + pay.sub; let acc = db.accounts[key];
      if (!acc) {
        const guest = str(b.guestUid, 40);
        const uid = (guest && !db.uidOwner[guest] && secretOk(guest, req.headers['x-st-secret'])) ? guest : 'u_' + crypto.createHmac('sha256', SECRET).update(key).digest('hex').slice(0, 16);
        acc = db.accounts[key] = { uid, provider: prov, name: str(pay.name || b.name || String(pay.email || '').split('@')[0], 30) || 'Skiër', email: str(pay.email, 80), created: Date.now() };
        db.uidOwner[uid] = key;
      }
      for (const [k, s] of Object.entries(db.sessions)) if (s.exp < Date.now()) delete db.sessions[k];
      for (const [k, e] of Object.entries(db.revoked)) if (e < Date.now()) delete db.revoked[k];
      const token = makeToken(acc, key);
      db.sessions[sha(token)] = { uid: acc.uid, exp: Date.now() + DAYS90, iat: Date.now(), key }; dirty = true;
      return json(res, 200, { token, user: publicUser(acc.uid), groups: groupsOf(acc.uid) });
    }
    if (p === '/api/dm' && req.method === 'GET') {
      const uid = str(url.searchParams.get('uid'), 40);
      if (!secretOk(uid, req.headers['x-st-secret'])) return json(res, 403, { error: 'Geen toegang' });
      const contacts = {};
      for (const g of Object.values(db.groups)) if (g.members[uid]) for (const o of Object.values(g.members)) if (o.uid !== uid) (contacts[o.uid] = contacts[o.uid] || { uid: o.uid, name: o.name, groups: [] }).groups.push(g.name);
      const threads = Object.values(db.dms).filter(t => t.a === uid || t.b === uid).map(t => { const w = t.a === uid ? t.b : t.a, last = t.msgs[t.msgs.length - 1]; return { with: w, name: contacts[w]?.name || (last && last.from === w ? last.fromName : 'Onbekend'), last }; }).filter(t => t.last).sort((x, y) => y.last.ts - x.last.ts);
      return json(res, 200, { contacts: Object.values(contacts), threads });
    }
    const dmm = p.match(/^\/api\/dm\/([^/]+)$/);
    if (dmm) {
      const w = str(decodeURIComponent(dmm[1]), 40);
      if (req.method === 'GET') {
        const uid = str(url.searchParams.get('uid'), 40);
        if (!secretOk(uid, req.headers['x-st-secret'])) return json(res, 403, { error: 'Geen toegang' });
        const t = db.dms[dmKey(uid, w)]; return json(res, 200, { messages: t ? t.msgs : [] });
      }
      if (req.method === 'POST') {
        const b = await readBody(req), uid = str(b.uid, 40), text = str(b.text, 500);
        if (!secretOk(uid, req.headers['x-st-secret'])) return json(res, 403, { error: 'Geen toegang' });
        if (!text || uid === w || !shared(uid, w)) return json(res, 400, { error: 'Je kunt alleen leden uit je groepen berichten sturen' });
        const k = dmKey(uid, w), t = db.dms[k] || (db.dms[k] = { a: uid, b: w, msgs: [] });
        const fromName = Object.values(db.groups).map(g => g.members[uid]).find(Boolean)?.name || 'Skiër';
        const msg = { id: crypto.randomUUID(), from: uid, to: w, fromName, text, ts: Date.now() };
        t.msgs.push(msg); if (t.msgs.length > 200) t.msgs.splice(0, t.msgs.length - 200); dirty = true;
        for (const id of [uid, w]) for (const s of dmSocks.get(id) || []) send(s, { type: 'dm', message: msg });
        return json(res, 200, { message: msg });
      }
    }

    if (p === '/api/leaderboard') {
      if (req.method === 'POST') {
        const b = await readBody(req), uid = str(b.uid, 40); if (!uid) return json(res, 400, { error: 'uid ontbreekt' });
        const date = new Date().toISOString().slice(0, 10);
        db.board[uid] = { uid, name: str(b.name, 30) || 'Skiër', mode: b.mode === 'snowboard' ? 'snowboard' : 'ski', resortKey: str(b.resortKey, 80), topSpeed: num(b.topSpeed) ?? 0, distance: num(b.distance) ?? 0, verticalDown: num(b.verticalDown) ?? 0, runs: num(b.runs) ?? 0, date, updatedAt: Date.now() };
        dirty = true; return json(res, 200, { ok: true });
      }
      const cut = Date.now() - 36 * 3600e3;
      const entries = Object.values(db.board).filter(e => e.updatedAt > cut).sort((a, b) => b.topSpeed - a.topSpeed).slice(0, 100);
      return json(res, 200, { entries });
    }

    if (p === '/api/groups' && req.method === 'POST') {
      const b = await readBody(req), name = str(b.name, 40), uid = str(b.uid, 40);
      if (!name || !uid) return json(res, 400, { error: 'Geef een groepsnaam op' });
      if (Object.keys(db.groups).length > 5000) return json(res, 503, { error: 'Server vol' });
      const g = { code: newCode(), name, createdAt: Date.now(), resortKey: str(b.resortKey, 80), members: {}, messages: [] };
      db.groups[g.code] = g; member(g, uid, b.userName, b.mode); bind(req, uid);
      return json(res, 200, { group: g });
    }
    if (p === '/api/groups/join' && req.method === 'POST') {
      const b = await readBody(req), g = db.groups[norm(b.code)], uid = str(b.uid, 40);
      if (!g || !uid) return json(res, 404, { error: 'Uitnodigingscode niet gevonden' });
      if (!g.members[uid] && Object.keys(g.members).length >= 30) return json(res, 400, { error: 'Groep is vol' });
      const m = member(g, uid, b.userName, b.mode); bind(req, uid);
      broadcast(g.code, { type: 'member_updated', code: g.code, member: m });
      return json(res, 200, { group: g });
    }
    const m = p.match(/^\/api\/groups\/([A-Za-z0-9]+)(?:\/(leave|messages))?$/);
    if (m) {
      const g = db.groups[norm(m[1])];
      if (!g) return json(res, 404, { error: 'Groep niet gevonden' });
      if (!m[2] && req.method === 'GET') return json(res, 200, { group: g });
      if (m[2] === 'leave' && req.method === 'POST') {
        const uid = str((await readBody(req)).uid, 40);
        delete g.members[uid]; dirty = true;
        broadcast(g.code, { type: 'member_left', code: g.code, uid });
        if (!Object.keys(g.members).length) { delete db.groups[g.code]; subs.delete(g.code); }
        return json(res, 200, { ok: true });
      }
      if (m[2] === 'messages' && req.method === 'POST') {
        const b = await readBody(req), text = str(b.text, 500), uid = str(b.uid, 40);
        if (!text || !uid) return json(res, 400, { error: 'Leeg bericht' });
        const msg = addMessage(g, uid, b.name, text);
        return json(res, 200, { message: msg });
      }
    }
    json(res, 404, { error: 'Niet gevonden' });
  } catch (e) { json(res, 500, { error: 'Serverfout' }); }
});

function addMessage(g, uid, name, text) {
  const msg = { id: crypto.randomUUID(), uid, name: str(name, 30) || 'Skiër', text, ts: Date.now() };
  g.messages.push(msg); if (g.messages.length > 150) g.messages.splice(0, g.messages.length - 150);
  dirty = true; broadcast(g.code, { type: 'chat_message', code: g.code, message: msg });
  return msg;
}

const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', ws => {
  ws.codes = new Set(); ws.alive = true; ws.on('pong', () => { ws.alive = true; });
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (d.type === 'dm_auth') {
      const u = str(d.uid, 40);
      if (secretOk(u, d.secret)) { ws.dmUid = u; if (!dmSocks.has(u)) dmSocks.set(u, new Set()); dmSocks.get(u).add(ws); send(ws, { type: 'dm_ready' }); } else send(ws, { type: 'dm_denied' });
      return;
    }
    const code = norm(d.code), g = db.groups[code], uid = str(d.uid, 40);
    if (!g || !uid) return;
    if (d.type === 'join_group') {
      if (!g.members[uid] && Object.keys(g.members).length >= 30) return;
      const mem = member(g, uid, d.name, d.mode);
      if (!subs.has(code)) subs.set(code, new Set());
      subs.get(code).add(ws); ws.codes.add(code);
      send(ws, { type: 'group_snapshot', group: g });
      broadcast(code, { type: 'member_updated', code, member: mem }, ws);
    } else if (!g.members[uid]) { return; }
    else if (d.type === 'location_update') {
      const pl = d.payload || {}, mem = g.members[uid], share = pl.sharingLocation === true;
      Object.assign(mem, { name: str(pl.name, 30) || mem.name, mode: pl.mode === 'snowboard' ? 'snowboard' : 'ski', sharingLocation: share,
        lat: share ? num(pl.lat) : null, lon: share ? num(pl.lon) : null, alt: num(pl.alt), speed: num(pl.speed) ?? 0, state: str(pl.state, 20) || 'idle',
        topSpeed: num(pl.topSpeed) ?? 0, distance: num(pl.distance) ?? 0, verticalDown: num(pl.verticalDown) ?? 0, runs: num(pl.runs) ?? 0, updatedAt: Date.now() });
      dirty = true; broadcast(code, { type: 'member_updated', code, member: mem }, ws);
    } else if (d.type === 'chat_message') {
      const text = str(d.text, 500); if (text) addMessage(g, uid, d.name, text);
    }
  });
  ws.on('close', () => { for (const c of ws.codes) subs.get(c)?.delete(ws); if (ws.dmUid) dmSocks.get(ws.dmUid)?.delete(ws); });
});
setInterval(() => wss.clients.forEach(ws => { if (!ws.alive) return ws.terminate(); ws.alive = false; ws.ping(); }), 30000);

server.listen(PORT, () => console.log('SkiTrack Pro draait op http://localhost:' + PORT));
