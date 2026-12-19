// ==========================================================================
// ppx.mjs — Pars Proxy "Sanaei v3" layer
// Inbounds + global clients (traffic / expiry / enable) + per-client
// subscription (/sub/<subId>) + panel JSON API. Plugs into worker.mjs via
// globalThis.PPX (auth / traffic accounting hooks) and handle().
// ==========================================================================
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import EMBED from './assets.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PUB = path.join(HERE, 'public');
const KEY = 'ppx:db';
const GB = 1024 ** 3;
const DAY = 86400000;
const RESERVED_SUB = new Set(['page', 'xray', 'xray-json', 'vless', 'trojan', 'singbox', 'clash', 'warp', 'amnezia', 'openvpn', 'ss', 'all']);
const RESERVED_PATHS = ['/panel', '/sub', '/assets', '/api', '/dns-query', '/dns-json'];

let ENV = null, KV = null, DB = null, dirty = false;
const online = new Map();           // clientId -> { n, last }
const session = { open: 0, up: 0, down: 0 };
const hist = [];                    // runtime samples for charts
let idx = { vless: new Map(), trojan: new Map() };
let lastCpu = null, lastNet = { t: Date.now(), up: 0, down: 0, upS: 0, downS: 0 };
const startedAt = Date.now();

const rid = (n = 16) => { const cs = 'abcdefghijklmnopqrstuvwxyz0123456789'; const b = crypto.randomBytes(n); let s = ''; for (let i = 0; i < n; i++) s += cs[b[i] % cs.length]; return s; };
const sha224 = (s) => crypto.createHash('sha224').update(String(s)).digest('hex');
const normPath = (p) => { p = String(p || '').trim(); if (!p.startsWith('/')) p = '/' + p; return p.replace(/\/+$/, '') || '/'; };
const num = (v, d = 0) => { const n = Number(v); return Number.isFinite(n) ? n : d; };
const bool = (v, d = false) => (v === undefined || v === null ? d : v === true || v === 'true' || v === 1 || v === '1' || v === 'on');

// ---------- defaults ----------
const DEFAULT_SETTINGS = () => ({
  title: 'Pars Proxy',
  supportUrl: 'https://t.me/matixnet',
  announce: 'هر موقع قطع شد!! بروزرسانی کن',
  updateHours: 6,
  infoConfig: true,        // first "status" pseudo-config in the subscription (name 👤 usage 🔋 ✅ days 📆)
  announceConfig: true,    // second pseudo-config showing the announce text
  remarkInfo: false,       // append remaining data / days to every real config name
  publicHost: '',          // override the address in links (domain / clean IP)
  publicPort: 0,
  security: 'auto',        // auto | none | tls
  fp: 'chrome',
  alpn: 'http/1.1',
  showApps: true
});

const SEED = [
  ['Germany', '🇩🇪', 'vless', '/de-1'], ['Germany', '🇩🇪', 'trojan', '/de-2'],
  ['Turkey', '🇹🇷', 'vless', '/tr-1'], ['Turkey', '🇹🇷', 'trojan', '/tr-2'], ['Turkey', '🇹🇷', 'vless', '/tr-3'], ['Turkey', '🇹🇷', 'trojan', '/tr-4'],
  ['Finland', '🇫🇮', 'vless', '/fi-1'], ['Finland', '🇫🇮', 'trojan', '/fi-2'], ['Netherlands', '🇳🇱', 'vless', '/nl-1'], ['United Kingdom', '🇬🇧', 'trojan', '/uk-1']
];

function newInbound(o, id) {
  return {
    id, remark: String(o.remark || 'Inbound ' + id).slice(0, 60), flag: String(o.flag || '').slice(0, 8), enable: bool(o.enable, true),
    protocol: o.protocol === 'trojan' ? 'trojan' : 'vless', network: o.network === 'xhttp' ? 'xhttp' : 'ws',
    path: normPath(o.path || '/' + rid(6)), address: String(o.address || '').trim(), port: num(o.port, 0) | 0,
    host: String(o.host || '').trim(), sni: String(o.sni || '').trim(), security: ['none', 'tls', 'auto'].includes(o.security) ? o.security : 'auto',
    fp: String(o.fp || '').trim(), alpn: String(o.alpn || '').trim(), note: String(o.note || '').slice(0, 200),
    up: num(o.up), down: num(o.down), totalGB: Math.max(0, num(o.totalGB)), expiryMs: num(o.expiryMs), createdAt: num(o.createdAt, Date.now())
  };
}
function newClient(o) {
  return {
    id: o.id || 'c_' + rid(10), email: String(o.email || 'user_' + rid(6)).trim().slice(0, 60), enable: bool(o.enable, true),
    uuid: o.uuid && /^[0-9a-f-]{36}$/i.test(o.uuid) ? String(o.uuid).toLowerCase() : crypto.randomUUID(),
    password: o.password ? String(o.password) : rid(16), subId: o.subId ? String(o.subId) : rid(16),
    totalGB: Math.max(0, num(o.totalGB)), expiryMs: num(o.expiryMs), up: num(o.up), down: num(o.down),
    inboundIds: Array.isArray(o.inboundIds) ? [...new Set(o.inboundIds.map(Number))] : [], comment: String(o.comment || '').slice(0, 200),
    createdAt: num(o.createdAt, Date.now()), lastOnline: num(o.lastOnline), resetDays: Math.max(0, num(o.resetDays)), nextReset: num(o.nextReset)
  };
}
function seedDb() {
  const db = { v: 1, settings: DEFAULT_SETTINGS(), inbounds: [], clients: [], hist: [] };
  SEED.forEach(([remark, flag, protocol, p], i) => db.inbounds.push(newInbound({ remark, flag, protocol, path: p }, i + 1)));
  db.clients.push(newClient({ email: 'parspanel_' + rid(7), comment: 'کاربر پیش‌فرض', inboundIds: db.inbounds.map((x) => x.id) }));
  return db;
}

// ---------- persistence ----------
function reindex() {
  const v = new Map(), t = new Map();
  for (const c of DB.clients) { v.set(c.uuid.toLowerCase(), c); t.set(sha224(c.password), c); }
  idx = { vless: v, trojan: t };
}
async function load() {
  let raw = null;
  try { raw = await KV.get(KEY); } catch {}
  try { DB = raw ? JSON.parse(raw) : null; } catch { DB = null; }
  if (!DB || !Array.isArray(DB.inbounds)) { DB = seedDb(); dirty = true; }
  DB.settings = Object.assign(DEFAULT_SETTINGS(), DB.settings || {});
  DB.clients = (DB.clients || []).map((c) => newClient(c));
  DB.inbounds = DB.inbounds.map((i) => newInbound(i, i.id));
  DB.hist = Array.isArray(DB.hist) ? DB.hist.slice(-288) : [];
  reindex();
  await save();
}
async function save() { dirty = false; try { await KV.put(KEY, JSON.stringify(DB)); } catch (e) { console.warn('[ppx] save failed:', e.message); } }
const mark = () => { dirty = true; };
const flushNow = () => { if (!DB || !KV) return; try { KV.put(KEY, JSON.stringify(DB)); if (typeof KV.flushNow === 'function') KV.flushNow(); } catch {} };

// ---------- status helpers ----------
const usedOf = (c) => c.up + c.down;
function clientStatus(c, now = Date.now()) {
  if (!c.enable) return 'disabled';
  if (c.expiryMs > 0 && now > c.expiryMs) return 'expired';
  if (c.totalGB > 0 && usedOf(c) >= c.totalGB * GB) return 'depleted';
  return c.totalGB > 0 || c.expiryMs > 0 ? 'active' : 'unlimited';
}
const usable = (c) => { const s = clientStatus(c); return s === 'active' || s === 'unlimited'; };
function inboundOk(i) { return i.enable && !(i.totalGB > 0 && i.up + i.down >= i.totalGB * GB) && !(i.expiryMs > 0 && Date.now() > i.expiryMs); }
const wsPathMap = () => { const m = new Map(); for (const i of DB.inbounds) m.set(i.path, i); return m; };

function resetCycle() {
  const now = Date.now();
  for (const c of DB.clients) if (c.resetDays > 0 && c.nextReset && now >= c.nextReset) { c.up = 0; c.down = 0; c.nextReset = now + c.resetDays * DAY; mark(); }
}

// ---------- engine hooks (called from worker.mjs) ----------
function auth(kind, cred, wsPath) {
  if (!DB) return null;
  const c = (kind === 'vless' ? idx.vless : idx.trojan).get(String(cred).toLowerCase());
  if (!c || !usable(c)) return null;
  const p = wsPath ? normPath(wsPath) : null;
  let inb = null;
  for (const id of c.inboundIds) {
    const i = DB.inbounds.find((x) => x.id === id);
    if (i && inboundOk(i) && i.protocol === kind && (!p || i.path === p)) { inb = i; break; }
  }
  if (!inb) return null;
  if (c.expiryMs < 0) { c.expiryMs = Date.now() + -c.expiryMs; mark(); }   // "start after first use"
  return { c, inb };
}
function openSession(ref) {
  const { c, inb } = ref;
  const r = online.get(c.id) || { n: 0, last: 0 };
  r.n++; r.last = Date.now(); online.set(c.id, r);
  c.lastOnline = Date.now(); session.open++;
  let closed = false;
  return {
    up(n) { c.up += n; inb.up += n; session.up += n; dirty = true; },
    down(n) { c.down += n; inb.down += n; session.down += n; dirty = true; },
    ok() { r.last = Date.now(); return usable(c) && inboundOk(inb); },
    close() { if (closed) return; closed = true; r.n = Math.max(0, r.n - 1); session.open = Math.max(0, session.open - 1); }
  };
}
const isWsPath = (p) => !!DB && DB.inbounds.some((i) => i.enable && i.network === 'ws' && i.path === normPath(p));
const isXhttpPath = (p) => !!DB && DB.inbounds.some((i) => i.enable && i.network === 'xhttp' && i.path === normPath(p));

// ---------- links ----------
function ctxFor(request) {
  const W = globalThis.__PPW; const hi = W.ppHostInfo(request, ENV); const S = DB.settings;
  const sec = S.security === 'none' ? false : S.security === 'tls' ? true : hi.tls;
  return { hi, tls: sec, hostname: hi.hostname, port: hi.port, origin: `${hi.tls ? 'https' : 'http'}://${hi.host}` };
}
const bracket = (a) => (a.includes(':') && !a.startsWith('[') ? `[${a}]` : a);
function buildLink(c, inb, ctx, remark) {
  const S = DB.settings;
  const tls = inb.security === 'auto' ? ctx.tls : inb.security === 'tls';
  const addr = inb.address || S.publicHost || ctx.hostname;
  const port = inb.port || num(S.publicPort) || ctx.port;
  const host = inb.host || ctx.hostname;
  const q = new URLSearchParams();
  if (inb.protocol === 'vless') q.set('encryption', 'none');
  q.set('security', tls ? 'tls' : 'none'); q.set('type', inb.network);
  if (inb.network === 'xhttp') { q.set('mode', 'stream-one'); q.set('path', inb.path); q.set('host', host); }
  else { q.set('host', host); q.set('path', inb.path); }
  if (tls) { q.set('sni', inb.sni || host); const fp = inb.fp || S.fp; if (fp) q.set('fp', fp); const al = inb.alpn || S.alpn; if (al) q.set('alpn', al); }
  const cred = inb.protocol === 'vless' ? c.uuid : encodeURIComponent(c.password);
  return `${inb.protocol}://${cred}@${bracket(addr)}:${port}?${q.toString().replace(/\+/g, '%20')}#${encodeURIComponent(remark)}`;
}
function fmtBytes(n) { if (!n) return '0 B'; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(2)) + ' ' + u[i]; }
function daysLeft(c) { if (c.expiryMs > 0) return Math.max(0, Math.ceil((c.expiryMs - Date.now()) / DAY)); if (c.expiryMs < 0) return Math.ceil(-c.expiryMs / DAY); return null; }
function infoRemark(c) {
  const st = clientStatus(c); const d = daysLeft(c);
  const data = c.totalGB > 0 ? fmtBytes(Math.max(0, c.totalGB * GB - usedOf(c))) : fmtBytes(usedOf(c));
  return `${c.email}👤(${data}🔋)(${st === 'active' || st === 'unlimited' ? '✅' : '⛔'})(${d === null ? '∞' : d}📆)`;
}
function configsFor(c, ctx) {
  const S = DB.settings; const out = [];
  for (const id of c.inboundIds) {
    const inb = DB.inbounds.find((x) => x.id === id); if (!inb || !inb.enable) continue;
    let remark = inb.remark;
    if (S.remarkInfo) { const d = daysLeft(c); remark += ` | ${c.totalGB > 0 ? fmtBytes(Math.max(0, c.totalGB * GB - usedOf(c))) : '∞'} | ${d === null ? '∞' : d + 'd'}`; }
    out.push({ inboundId: inb.id, remark, protocol: inb.protocol, network: inb.network, path: inb.path, link: buildLink(c, inb, ctx, remark), inb });
  }
  return out;
}
const DUMMY = (remark) => `vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&security=none&type=tcp#${encodeURIComponent(remark)}`;
function subLines(c, ctx) {
  const S = DB.settings; const lines = [];
  if (S.infoConfig) lines.push({ remark: infoRemark(c), link: DUMMY(infoRemark(c)), pseudo: true });
  if (S.announceConfig && S.announce) lines.push({ remark: S.announce, link: DUMMY(S.announce), pseudo: true });
  const real = configsFor(c, ctx);
  return { pseudo: lines, real };
}
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const uniq = (names) => { const seen = new Map(); return names.map((n) => { const k = seen.get(n) || 0; seen.set(n, k + 1); return k ? `${n} ${k + 1}` : n; }); };
function clashYaml(c, ctx) {
  const { real } = subLines(c, ctx); const names = uniq(real.map((r) => r.remark)); const S = DB.settings;
  let y = 'mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nipv6: false\nproxies:\n';
  real.forEach((r, i) => {
    const inb = r.inb; const tls = inb.security === 'auto' ? ctx.tls : inb.security === 'tls'; const host = inb.host || ctx.hostname;
    y += `  - name: ${JSON.stringify(names[i])}\n    type: ${inb.protocol}\n    server: ${JSON.stringify(inb.address || S.publicHost || ctx.hostname)}\n    port: ${inb.port || num(S.publicPort) || ctx.port}\n`;
    y += inb.protocol === 'vless' ? `    uuid: ${c.uuid}\n` : `    password: ${JSON.stringify(c.password)}\n`;
    y += `    udp: true\n    network: ws\n    tls: ${tls}\n`;
    if (tls) y += `    servername: ${JSON.stringify(inb.sni || host)}\n    client-fingerprint: ${inb.fp || S.fp || 'chrome'}\n${inb.protocol === 'trojan' ? '    sni: ' + JSON.stringify(inb.sni || host) + '\n' : ''}`;
    y += `    ws-opts:\n      path: ${JSON.stringify(inb.path)}\n      headers:\n        Host: ${JSON.stringify(host)}\n`;
  });
  const list = names.map((n) => `      - ${JSON.stringify(n)}`).join('\n');
  y += `proxy-groups:\n  - name: "🚀 Pars Proxy"\n    type: select\n    proxies:\n      - "⚡ Auto"\n${list}\n  - name: "⚡ Auto"\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies:\n${list}\nrules:\n  - GEOIP,IR,DIRECT\n  - MATCH,"🚀 Pars Proxy"\n`;
  return y;
}
function singboxJson(c, ctx) {
  const { real } = subLines(c, ctx); const names = uniq(real.map((r) => r.remark)); const S = DB.settings;
  const outs = real.map((r, i) => {
    const inb = r.inb; const tls = inb.security === 'auto' ? ctx.tls : inb.security === 'tls'; const host = inb.host || ctx.hostname;
    const o = { type: inb.protocol, tag: names[i], server: inb.address || S.publicHost || ctx.hostname, server_port: inb.port || num(S.publicPort) || ctx.port };
    if (inb.protocol === 'vless') o.uuid = c.uuid; else o.password = c.password;
    o.transport = inb.network === 'xhttp' ? { type: 'http', path: inb.path, host: [host] } : { type: 'ws', path: inb.path, headers: { Host: host } };
    if (tls) o.tls = { enabled: true, server_name: inb.sni || host, utls: { enabled: true, fingerprint: inb.fp || S.fp || 'chrome' } };
    return o;
  });
  return JSON.stringify({
    log: { level: 'warn' }, dns: { servers: [{ tag: 'remote', address: 'https://1.1.1.1/dns-query', detour: 'proxy' }, { tag: 'local', address: 'local' }], rules: [{ outbound: 'any', server: 'local' }] },
    inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 }],
    outbounds: [{ type: 'selector', tag: 'proxy', outbounds: ['auto', ...names] }, { type: 'urltest', tag: 'auto', outbounds: names, url: 'http://www.gstatic.com/generate_204', interval: '5m' }, ...outs, { type: 'direct', tag: 'direct' }],
    route: { rules: [{ protocol: 'dns', outbound: 'dns-out' }, { geoip: ['ir'], outbound: 'direct' }], final: 'proxy' }
  }, null, 2);
}

// ---------- system status ----------
function cpuPct() {
  const cur = os.cpus().map((c) => c.times); let pct = 0;
  if (lastCpu && lastCpu.length === cur.length) {
    let idle = 0, total = 0;
    cur.forEach((t, i) => { const p = lastCpu[i]; const d = (k) => t[k] - p[k]; idle += d('idle'); total += d('user') + d('nice') + d('sys') + d('idle') + d('irq'); });
    pct = total > 0 ? Math.round((1 - idle / total) * 100) : 0;
  }
  lastCpu = cur; return pct;
}
function sampler() {
  const now = Date.now(); const dt = Math.max(1, (now - lastNet.t) / 1000);
  lastNet.upS = (session.up - lastNet.up) / dt; lastNet.downS = (session.down - lastNet.down) / dt; lastNet.up = session.up; lastNet.down = session.down; lastNet.t = now;
  const cpu = cpuPct(); const tm = os.totalmem(), fm = os.freemem();
  hist.push({ t: now, cpu, mem: Math.round((1 - fm / tm) * 100), up: lastNet.upS, down: lastNet.downS });
  if (hist.length > 90) hist.shift();
  if (now % 300000 < 20000) { DB.hist.push({ t: now, up: DB.inbounds.reduce((a, i) => a + i.up, 0), down: DB.inbounds.reduce((a, i) => a + i.down, 0) }); if (DB.hist.length > 288) DB.hist.shift(); mark(); }
  resetCycle();
}
function status() {
  const tm = os.totalmem(), fm = os.freemem(); let disk = null;
  try { const s = fs.statfsSync(process.env.DATA_DIR || HERE); disk = { total: s.blocks * s.bsize, free: s.bavail * s.bsize }; } catch {}
  const now = Date.now(); const cs = DB.clients;
  const onl = [...online.entries()].filter(([, r]) => r.n > 0 || now - r.last < 60000).length;
  return {
    cpu: hist.length ? hist[hist.length - 1].cpu : 0, cores: os.cpus().length, load: os.loadavg(), mem: { total: tm, used: tm - fm }, proc: process.memoryUsage().rss, disk,
    uptime: os.uptime(), panelUptime: Math.floor((now - startedAt) / 1000), node: process.version, platform: `${os.type()} ${os.release()}`, arch: os.arch(),
    speed: { up: lastNet.upS, down: lastNet.downS }, totals: { up: DB.inbounds.reduce((a, i) => a + i.up, 0), down: DB.inbounds.reduce((a, i) => a + i.down, 0), sessionUp: session.up, sessionDown: session.down },
    sessions: session.open, online: onl,
    counts: { inbounds: DB.inbounds.length, inboundsOn: DB.inbounds.filter((i) => i.enable).length, clients: cs.length, active: cs.filter(usable).length, expired: cs.filter((c) => clientStatus(c) === 'expired').length, depleted: cs.filter((c) => clientStatus(c) === 'depleted').length, disabled: cs.filter((c) => !c.enable).length },
    hist, trafficHist: DB.hist.slice(-96), now, version: '6.0.0'
  };
}

// ---------- serialization for the UI ----------
function pubInbound(i) {
  const cl = DB.clients.filter((c) => c.inboundIds.includes(i.id));
  return { ...i, clientCount: cl.length, activeCount: cl.filter(usable).length, onlineCount: cl.filter((c) => (online.get(c.id)?.n || 0) > 0).length };
}
function pubClient(c, ctx) {
  const st = clientStatus(c); const r = online.get(c.id); const cfg = configsFor(c, ctx);
  return { ...c, status: st, used: usedOf(c), online: !!(r && r.n > 0), conns: r ? r.n : 0, daysLeft: daysLeft(c), subUrl: `${ctx.origin}/sub/${c.subId}`, links: cfg.map(({ inb, ...x }) => x) };
}
const J = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
const fail = (msg, status = 400) => J({ ok: false, error: msg }, status);

// ---------- panel API ----------
async function api(request, pathname) {
  const W = globalThis.__PPW;
  if (!(await W.isAuthed(request, ENV))) return fail('unauthorized', 401);
  const route = pathname.replace(/^\/panel\/api\//, '');
  const method = request.method;
  if (method !== 'GET' && request.headers.get('x-requested-with') !== 'pars') return fail('bad request', 403);
  const ctx = ctxFor(request);
  const body = method === 'POST' ? await request.json().catch(() => ({})) : {};
  const done = async (extra = {}) => { await save(); reindex(); return J({ ok: true, ...extra }); };

  if (route === 'status') return J({ ok: true, status: status() });
  if (route === 'state') return J({ ok: true, settings: DB.settings, inbounds: DB.inbounds.map(pubInbound), clients: DB.clients.map((c) => pubClient(c, ctx)), status: status(), origin: ctx.origin, legacyPath: (await W.getOrInitSettings(ENV)).proxyPath });

  if (route === 'inbounds/save') {
    const o = body || {}; const legacy = (await W.getOrInitSettings(ENV)).proxyPath;
    const p = normPath(o.path || '');
    if (!/^\/[A-Za-z0-9._~\-\/]{1,80}$/.test(p) || p === '/') return fail('مسیر نامعتبر است (فقط حروف انگلیسی، عدد و - _ / .)');
    if (RESERVED_PATHS.some((r) => p === r || p.startsWith(r + '/')) || p === normPath(legacy)) return fail('این مسیر رزرو شده است');
    if (DB.inbounds.some((i) => i.path === p && i.id !== o.id)) return fail('این مسیر قبلاً برای اینباند دیگری استفاده شده');
    if (o.id) {
      const cur = DB.inbounds.find((i) => i.id === Number(o.id)); if (!cur) return fail('اینباند پیدا نشد', 404);
      const upd = newInbound({ ...cur, ...o, path: p, id: cur.id, up: cur.up, down: cur.down, createdAt: cur.createdAt }, cur.id);
      if (upd.protocol !== cur.protocol) { for (const c of DB.clients) c.inboundIds = c.inboundIds; }
      Object.assign(cur, upd); return done({ id: cur.id });
    }
    const id = (DB.inbounds.reduce((m, i) => Math.max(m, i.id), 0) || 0) + 1;
    DB.inbounds.push(newInbound({ ...o, path: p }, id));
    if (bool(o.attachAll)) for (const c of DB.clients) c.inboundIds.push(id);
    return done({ id });
  }
  if (route === 'inbounds/delete') { const id = Number(body.id); DB.inbounds = DB.inbounds.filter((i) => i.id !== id); for (const c of DB.clients) c.inboundIds = c.inboundIds.filter((x) => x !== id); return done(); }
  if (route === 'inbounds/toggle') { const i = DB.inbounds.find((x) => x.id === Number(body.id)); if (!i) return fail('not found', 404); i.enable = !i.enable; return done({ enable: i.enable }); }
  if (route === 'inbounds/resetTraffic') { for (const i of DB.inbounds) if (body.all || i.id === Number(body.id)) { i.up = 0; i.down = 0; } return done(); }
  if (route === 'inbounds/clone') {
    const s = DB.inbounds.find((x) => x.id === Number(body.id)); if (!s) return fail('not found', 404);
    const id = DB.inbounds.reduce((m, i) => Math.max(m, i.id), 0) + 1; let p = s.path + '-' + rid(3); while (DB.inbounds.some((i) => i.path === p)) p = s.path + '-' + rid(4);
    DB.inbounds.push(newInbound({ ...s, id, path: p, up: 0, down: 0, remark: s.remark, createdAt: Date.now() }, id)); return done({ id });
  }

  if (route === 'clients/save') {
    const o = body || {}; const email = String(o.email || '').trim();
    if (!email) return fail('نام/ایمیل کاربر الزامی است');
    if (DB.clients.some((c) => c.email.toLowerCase() === email.toLowerCase() && c.id !== o.id)) return fail('این نام قبلاً استفاده شده');
    const ids = (Array.isArray(o.inboundIds) ? o.inboundIds : []).map(Number).filter((id) => DB.inbounds.some((i) => i.id === id));
    const totalGB = Math.max(0, num(o.totalGBnum ?? o.totalGB, 0));
    const tb = o.totalBytes !== undefined ? Math.max(0, num(o.totalBytes)) : totalGB;
    let expiryMs = o.expiryMs !== undefined ? num(o.expiryMs) : 0;
    if (o.expiryDays !== undefined && o.expiryDays !== '' && num(o.expiryDays) > 0) expiryMs = o.startOnFirstUse ? -num(o.expiryDays) * DAY : Date.now() + num(o.expiryDays) * DAY;
    if (o.id) {
      const c = DB.clients.find((x) => x.id === o.id); if (!c) return fail('not found', 404);
      if (o.subId && DB.clients.some((x) => x.subId === o.subId && x.id !== c.id)) return fail('subId تکراری است');
      Object.assign(c, { email, enable: bool(o.enable, c.enable), comment: String(o.comment ?? c.comment).slice(0, 200), inboundIds: ids, resetDays: Math.max(0, num(o.resetDays, c.resetDays)) });
      if (o.totalBytes !== undefined || o.totalGB !== undefined) c.totalGB = tb / (o.totalBytes !== undefined ? GB : 1);
      if (o.expiryMs !== undefined || o.expiryDays !== undefined) c.expiryMs = expiryMs;
      if (o.subId) c.subId = String(o.subId).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || c.subId;
      if (o.uuid && /^[0-9a-f-]{36}$/i.test(o.uuid)) c.uuid = o.uuid.toLowerCase();
      if (o.password) c.password = String(o.password);
      if (c.resetDays > 0 && !c.nextReset) c.nextReset = Date.now() + c.resetDays * DAY;
      return done({ id: c.id });
    }
    const c = newClient({ ...o, email, inboundIds: ids, totalGB: tb / (o.totalBytes !== undefined ? GB : 1), expiryMs });
    if (c.resetDays > 0) c.nextReset = Date.now() + c.resetDays * DAY;
    if (DB.clients.some((x) => x.subId === c.subId)) c.subId = rid(16);
    DB.clients.push(c); return done({ id: c.id });
  }
  if (route === 'clients/bulk') {
    const n = Math.min(500, Math.max(1, num(body.count, 1))); const prefix = String(body.prefix || 'user').replace(/[^\w.-]/g, '').slice(0, 30) || 'user';
    const ids = (Array.isArray(body.inboundIds) ? body.inboundIds : DB.inbounds.map((i) => i.id)).map(Number);
    const days = num(body.expiryDays); const gb = Math.max(0, num(body.totalGB)); let created = 0;
    for (let k = 0; k < n; k++) { let email; do { email = `${prefix}_${rid(5)}`; } while (DB.clients.some((c) => c.email === email)); DB.clients.push(newClient({ email, inboundIds: ids, totalGB: gb, expiryMs: days > 0 ? (body.startOnFirstUse ? -days * DAY : Date.now() + days * DAY) : 0 })); created++; }
    return done({ created });
  }
  if (route === 'clients/delete') { const set = new Set(body.ids || []); DB.clients = DB.clients.filter((c) => !set.has(c.id)); online.forEach((_, k) => { if (set.has(k)) online.delete(k); }); return done(); }
  if (route === 'clients/toggle') { const c = DB.clients.find((x) => x.id === body.id); if (!c) return fail('not found', 404); c.enable = !c.enable; return done({ enable: c.enable }); }
  if (route === 'clients/resetTraffic') { for (const c of DB.clients) if (body.all || (body.ids || []).includes(c.id)) { c.up = 0; c.down = 0; } return done(); }
  if (route === 'clients/attach') {
    const set = new Set(body.ids || []); const ins = (body.inboundIds || []).map(Number).filter((id) => DB.inbounds.some((i) => i.id === id));
    for (const c of DB.clients) if (set.has(c.id)) c.inboundIds = body.mode === 'remove' ? c.inboundIds.filter((x) => !ins.includes(x)) : body.mode === 'set' ? [...new Set(ins)] : [...new Set([...c.inboundIds, ...ins])];
    return done();
  }
  if (route === 'clients/regen') { const c = DB.clients.find((x) => x.id === body.id); if (!c) return fail('not found', 404); if (body.what === 'sub') c.subId = rid(16); else { c.uuid = crypto.randomUUID(); c.password = rid(16); } return done(); }

  if (route === 'settings/save') {
    const s = DB.settings, o = body || {};
    for (const k of ['title', 'supportUrl', 'announce', 'publicHost', 'fp', 'alpn']) if (o[k] !== undefined) s[k] = String(o[k]).slice(0, 300).trim();
    for (const k of ['infoConfig', 'announceConfig', 'remarkInfo', 'showApps']) if (o[k] !== undefined) s[k] = bool(o[k]);
    if (o.updateHours !== undefined) s.updateHours = Math.max(1, Math.min(168, num(o.updateHours, 6)));
    if (o.publicPort !== undefined) s.publicPort = Math.max(0, Math.min(65535, num(o.publicPort)));
    if (o.security !== undefined && ['auto', 'none', 'tls'].includes(o.security)) s.security = o.security;
    return done();
  }
  if (route === 'backup') return new Response(JSON.stringify(DB, null, 2), { headers: { 'Content-Type': 'application/json', 'Content-Disposition': `attachment; filename="pars-proxy-backup-${new Date().toISOString().slice(0, 10)}.json"` } });
  if (route === 'restore') {
    const d = body && body.db; if (!d || !Array.isArray(d.inbounds) || !Array.isArray(d.clients)) return fail('فایل پشتیبان نامعتبر است');
    DB = d; DB.settings = Object.assign(DEFAULT_SETTINGS(), d.settings || {}); DB.clients = DB.clients.map((c) => newClient(c)); DB.inbounds = DB.inbounds.map((i) => newInbound(i, i.id)); DB.hist = d.hist || []; return done();
  }
  if (route === 'seed') { DB = seedDb(); return done(); }
  return fail('not found', 404);
}

// ---------- subscription ----------
async function subscription(request, pathname) {
  const m = pathname.match(/^\/sub\/([A-Za-z0-9_-]{4,64})(?:\/(clash|singbox|json|page|raw))?$/);
  if (!m || RESERVED_SUB.has(m[1].toLowerCase())) return null;
  const c = DB.clients.find((x) => x.subId === m[1]); if (!c) return null;
  const ctx = ctxFor(request); const S = DB.settings; const url = new URL(request.url);
  const fmt = m[2] || url.searchParams.get('format') || '';
  const ua = request.headers.get('user-agent') || '';
  const isApp = /v2ray|hiddify|streisand|clash|mihomo|sing-?box|shadowrocket|nekobox|nekoray|v2box|happ|husi|karing|flclash|surfboard|quantumult|loon|stash|singbox|xray|v2rayn|okhttp|dart|curl|wget|python|go-http|axios|node|fetch|libcurl|cfnetwork\/.*darwin/i.test(ua);
  const isBrowser = /^Mozilla\//i.test(ua) && /(chrome|safari|firefox|edg|opr|samsungbrowser)\//i.test(ua) && !isApp;
  const wantsHtml = !fmt && isBrowser && /text\/html/i.test(request.headers.get('accept') || '') && !url.searchParams.has('raw');
  const total = c.totalGB > 0 ? Math.round(c.totalGB * GB) : 0;
  const expire = c.expiryMs > 0 ? Math.floor(c.expiryMs / 1000) : 0;
  const headers = {
    'Subscription-Userinfo': `upload=${Math.round(c.up)}; download=${Math.round(c.down)}; total=${total}; expire=${expire}`,
    'Profile-Title': 'base64:' + b64(S.title || 'Pars Proxy'), 'Profile-Update-Interval': String(S.updateHours || 6),
    'Support-Url': S.supportUrl || '', 'Profile-Web-Page-Url': `${ctx.origin}/sub/${c.subId}`, 'Cache-Control': 'no-store'
  };
  if (S.announce) headers.Announce = 'base64:' + b64(S.announce);
  if (wantsHtml || fmt === 'page') return new Response(subPage(c, ctx), { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  if (fmt === 'clash') return new Response(clashYaml(c, ctx), { headers: { ...headers, 'Content-Type': 'text/yaml; charset=utf-8', 'Content-Disposition': `attachment; filename="${c.subId}.yaml"` } });
  if (fmt === 'singbox' || fmt === 'json') return new Response(singboxJson(c, ctx), { headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' } });
  const { pseudo, real } = subLines(c, ctx);
  const body = [...pseudo, ...real].map((x) => x.link).join('\n');
  return new Response(b64(body), { headers: { ...headers, 'Content-Type': 'text/plain; charset=utf-8' } });
}
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
function subPage(c, ctx) {
  const S = DB.settings; const { real } = subLines(c, ctx); const st = clientStatus(c);
  const data = {
    title: S.title, email: c.email, status: st, up: c.up, down: c.down, total: c.totalGB > 0 ? c.totalGB * GB : 0, expiry: c.expiryMs, days: daysLeft(c), lastOnline: c.lastOnline,
    subUrl: `${ctx.origin}/sub/${c.subId}`, clash: `${ctx.origin}/sub/${c.subId}/clash`, singbox: `${ctx.origin}/sub/${c.subId}/singbox`, support: S.supportUrl, announce: S.announce, hours: S.updateHours, apps: S.showApps,
    configs: real.map((r) => ({ remark: r.remark, link: r.link, protocol: r.protocol, network: r.network }))
  };
  const json = JSON.stringify(data).replace(/</g, '\\u003c');
  return `<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(S.title)} — ${esc(c.email)}</title>
<link rel="icon" href="/assets/logo-dark.svg"><link rel="stylesheet" href="/assets/ppx.css"><script>try{var t=localStorage.getItem('ppx-theme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');document.documentElement.classList.toggle('dark',t==='dark');document.documentElement.setAttribute('data-theme',t)}catch(e){}</script>
<script src="/assets/qr.js"></script><script src="/assets/sub.js" defer></script></head><body><div id="subapp"></div><script id="subdata" type="application/json">${json}</script></body></html>`;
}

// ---------- static ----------
const MIME = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.json': 'application/json', '.ico': 'image/x-icon' };
function readAsset(rel) {
  const fp = path.normalize(path.join(PUB, rel));
  if (fp.startsWith(PUB + path.sep)) { try { if (fs.statSync(fp).isFile()) return fs.readFileSync(fp); } catch {} }   // disk copy wins (lets you drop in Vazirmatn)
  return EMBED[rel] ? Buffer.from(EMBED[rel], 'base64') : null;
}
function staticFile(pathname) {
  if (!pathname.startsWith('/assets/')) return null;
  let rel; try { rel = decodeURIComponent(pathname.slice(8)); } catch { return null; }
  if (rel.includes('..')) return null;
  const buf = readAsset(rel); if (!buf) return null;
  const ext = path.extname(rel).toLowerCase();
  return new Response(buf, { headers: { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': ext === '.woff' || ext === '.woff2' ? 'public, max-age=31536000, immutable' : 'no-cache' } });
}

// ---------- entry ----------
async function handle(request, env, ctx, url, pathname) {
  if (!DB) return null;
  if (pathname.startsWith('/assets/')) return staticFile(pathname);
  if (pathname === '/panel/ppx.js') {
    if (!(await globalThis.__PPW.isAuthed(request, env))) return new Response('unauthorized', { status: 401 });
    return new Response(readAsset('ppx.js'), { headers: { 'Content-Type': MIME['.js'], 'Cache-Control': 'no-store' } });
  }
  if (pathname.startsWith('/panel/api/')) return api(request, pathname);
  if (pathname.startsWith('/sub/')) return subscription(request, pathname);
  return null;
}
async function init(env) {
  if (globalThis.PPX) return;
  ENV = env; KV = env.MKV;
  await load();
  globalThis.PPX = { auth, open: openSession, isWsPath, isXhttpPath, handle, flushNow };
  setInterval(sampler, 10000).unref?.(); sampler();
  setInterval(() => { if (dirty) save(); }, 15000).unref?.();
  for (const sig of ['SIGINT', 'SIGTERM', 'beforeExit']) process.on(sig, () => flushNow());
  console.log(`[ppx] ready — ${DB.inbounds.length} inbounds, ${DB.clients.length} clients`);
}
export { init, handle, auth, openSession };
