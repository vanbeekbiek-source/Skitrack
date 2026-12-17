// Server voor SkiTrack Pro. Start met: npm install && npm start
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const HTML = path.join(__dirname, 'SkiTrack-Pro.html');

let db = { groups: {}, board: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA, 'utf8'))); } catch {}
let dirty = false;
db.secrets = db.secrets || {}; db.dms = db.dms || {};
const dmSocks = new Map();
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const isMember = uid => Object.values(db.groups).some(g => g.members[uid]);
function secretOk(uid, sec) {           // hoort dit uid bij dit apparaat?
  sec = String(sec || ''); if (!uid || sec.length < 16) return false;
  const h = sha(sec);
  if (db.secrets[uid]) return db.secrets[uid] === h;
  if (!isMember(uid)) return false;
  db.secrets[uid] = h; dirty = true; return true;
}
const bind = (req, uid) => { const sec = String(req.headers['x-st-secret'] || ''); if (uid && sec.length >= 16 && !db.secrets[uid]) { db.secrets[uid] = sha(sec); dirty = true; } };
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

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'), p = url.pathname;
  try {
    if (req.method === 'GET' && (p === '/' || p === '/SkiTrack-Pro.html')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return fs.createReadStream(HTML).pipe(res);
    }
    const ST = { '/manifest.webmanifest': 'application/manifest+json', '/sw.js': 'text/javascript', '/icon-192.png': 'image/png', '/icon-512.png': 'image/png', '/apple-touch-icon.png': 'image/png' };
    if (req.method === 'GET' && ST[p]) { res.writeHead(200, { 'content-type': ST[p], 'cache-control': 'no-cache' }); return fs.createReadStream(path.join(__dirname, p.slice(1))).pipe(res); }
    if (!p.startsWith('/api/')) { res.writeHead(404); return res.end(); }
    if (p === '/api/health') return json(res, 200, { ok: true });
    if (p === '/api/weather') return json(res, 404, { error: 'gebruik Open-Meteo' });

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
