'use strict';
/*
 * Pars Proxy - Node.js host (Katabump / VPS / any Node 18+ hosting)
 * Runs the same worker code as the Cloudflare version. No npm dependencies.
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { Readable } = require('node:stream');

const log = (...a) => process.stdout.write(a.join(' ') + '\n');
const logErr = (...a) => process.stderr.write(a.join(' ') + '\n');

// ---------- .env ----------
try {
  for (const line of fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
} catch {}

if (Number(process.versions.node.split('.')[0]) < 18) {
  logErr('Pars Proxy needs Node.js 18 or newer. Current: ' + process.version);
  process.exit(1);
}
if (!globalThis.crypto) globalThis.crypto = crypto.webcrypto;

const PORT = Number(process.env.PORT || process.env.SERVER_PORT || process.env.APP_PORT || 8080);
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const TRUST_PROXY = ['1', 'on', 'true', 'yes'].includes(String(process.env.TRUST_PROXY || '').toLowerCase());
fs.mkdirSync(DATA_DIR, { recursive: true });

// ---------- Response with status 101 / webSocket (Cloudflare semantics) ----------
const NativeResponse = globalThis.Response;
class PPResponse extends NativeResponse {
  constructor(body, init) {
    if (init && init.status === 101) {
      super(null, { status: 200, headers: init.headers });
      Object.defineProperty(this, '__ws', { value: init.webSocket });
      Object.defineProperty(this, 'status', { value: 101 });
    } else super(body, init);
  }
  get webSocket() { return this.__ws; }
}
globalThis.Response = PPResponse;

// ---------- WebSocket frames (RFC 6455, no dependencies) ----------
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) head = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}

class PPSocket extends EventTarget {
  constructor() {
    super();
    this.readyState = 0;
    this.binaryType = 'arraybuffer';
    this._sock = null;
    this._pending = [];
    this._hasMsgListener = false;
  }
  addEventListener(type, fn, opts) {
    super.addEventListener(type, fn, opts);
    if (type === 'message' && !this._hasMsgListener) {
      this._hasMsgListener = true;
      const q = this._pending; this._pending = [];
      for (const ev of q) this.dispatchEvent(ev);
    }
  }
  accept() { if (this.readyState === 0) this.readyState = 1; }
  send(data) {
    if (!this._sock || this._sock.destroyed || this.readyState !== 1) return;
    const buf = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data.buffer ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) : data);
    this._sock.write(encodeFrame(typeof data === 'string' ? 1 : 2, buf));
  }
  close(code = 1000, reason = '') {
    if (this.readyState >= 2) return;
    this.readyState = 2;
    try {
      const r = Buffer.from(String(reason).slice(0, 100));
      const p = Buffer.alloc(2 + r.length); p.writeUInt16BE(Number(code) || 1000, 0); r.copy(p, 2);
      this._sock && this._sock.write(encodeFrame(8, p));
      this._sock && this._sock.end();
    } catch {}
  }
  _emit(type, props) {
    const ev = Object.assign(new Event(type), props);
    if (type === 'message' && !this._hasMsgListener) this._pending.push(ev);
    else this.dispatchEvent(ev);
  }
}
globalThis.WebSocketPair = class {
  constructor() { const server = new PPSocket(); this[0] = { __server: server }; this[1] = server; }
};

function attachSocket(ws, socket, head) {
  ws._sock = socket;
  ws.readyState = 1;
  socket.setNoDelay(true);
  socket.setTimeout(0);
  let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  let frag = [], fragOp = 0, fragLen = 0, closed = false;
  const MAX = 32 * 1024 * 1024;
  const ping = setInterval(() => { try { socket.write(encodeFrame(9, Buffer.alloc(0))); } catch {} }, 25000);
  const finish = (code) => {
    if (closed) return; closed = true; clearInterval(ping); ws.readyState = 3;
    ws._emit('close', { code: code || 1006, reason: '', wasClean: code === 1000 });
    try { socket.destroy(); } catch {}
  };
  const parse = () => {
    for (;;) {
      if (buf.length < 2) return;
      const b0 = buf[0], b1 = buf[1];
      const fin = (b0 & 0x80) !== 0, op = b0 & 0x0f, masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if (len > MAX) { ws.close(1009, 'too big'); return finish(1009); }
      const need = off + (masked ? 4 : 0) + len;
      if (buf.length < need) return;
      let payload = buf.subarray(off + (masked ? 4 : 0), need);
      if (masked) {
        const m = buf.subarray(off, off + 4); payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3];
      }
      buf = buf.subarray(need);
      if (op === 8) { ws.close(1000); return finish(1000); }
      if (op === 9) { socket.write(encodeFrame(10, payload)); continue; }
      if (op === 10) continue;
      if (op === 1 || op === 2) { frag = [payload]; fragOp = op; fragLen = payload.length; }
      else if (op === 0) { frag.push(payload); fragLen += payload.length; if (fragLen > MAX) return finish(1009); }
      else continue;
      if (fin) {
        const all = frag.length === 1 ? frag[0] : Buffer.concat(frag); frag = [];
        const data = fragOp === 1 ? all.toString('utf8') : all.buffer.slice(all.byteOffset, all.byteOffset + all.byteLength);
        ws._emit('message', { data });
      }
    }
  };
  socket.on('data', (d) => { buf = buf.length ? Buffer.concat([buf, d]) : d; try { parse(); } catch { finish(1002); } });
  socket.on('close', () => finish(1006));
  socket.on('error', () => finish(1006));
  if (buf.length) try { parse(); } catch {}
}

// ---------- KV (file backed, same API as Workers KV subset) ----------
function createKV(file) {
  let data = {};
  try { data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch {}
  let timer = null;
  const flush = () => {
    timer = null;
    try { const tmp = file + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(data)); fs.renameSync(tmp, file); }
    catch (e) { logErr('KV write failed: ' + e.message); }
  };
  const schedule = () => { if (!timer) timer = setTimeout(flush, 250); };
  const alive = (r) => r && (!r.e || r.e > Date.now());
  for (const sig of ['exit', 'SIGINT', 'SIGTERM']) process.on(sig, () => { if (timer) { clearTimeout(timer); flush(); } if (sig !== 'exit') process.exit(0); });
  return {
    async get(key, opts) {
      const r = data[key];
      if (!alive(r)) { if (r) { delete data[key]; schedule(); } return null; }
      const type = typeof opts === 'string' ? opts : opts && opts.type;
      if (type === 'json') { try { return JSON.parse(r.v); } catch { return null; } }
      return r.v;
    },
    async put(key, value, opts) {
      const e = opts && opts.expirationTtl ? Date.now() + opts.expirationTtl * 1000 : opts && opts.expiration ? opts.expiration * 1000 : 0;
      data[key] = { v: typeof value === 'string' ? value : String(value), e };
      schedule();
    },
    async delete(key) { delete data[key]; schedule(); },
    async list(opts = {}) {
      const keys = Object.keys(data).filter((k) => k.startsWith(opts.prefix || '') && alive(data[k])).sort();
      return { keys: keys.slice(0, opts.limit || 1000).map((name) => ({ name })), list_complete: true };
    }
  };
}

// ---------- HTTP <-> Fetch bridge ----------
function clientIp(req) {
  if (TRUST_PROXY) {
    const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xf) return xf;
    if (req.headers['x-real-ip']) return String(req.headers['x-real-ip']);
  }
  return String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

function toRequest(req) {
  const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost';
  const proto = req.socket.encrypted ? 'https' : 'http';
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (k === 'cf-connecting-ip') continue;
    headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  }
  headers.set('cf-connecting-ip', clientIp(req));
  const init = { method: req.method, headers };
  if (!['GET', 'HEAD'].includes(req.method)) { init.body = Readable.toWeb(req); init.duplex = 'half'; }
  return new Request(`${proto}://${host}${req.url}`, init);
}

async function main() {
  const kv = createKV(path.join(DATA_DIR, 'kv.json'));
  const env = Object.assign({}, process.env, { MKV: kv, PP_RUNTIME: 'node' });
  const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); }, passThroughOnException() {} };
  try { globalThis.PPX_SPLASH = fs.readFileSync(path.join(__dirname, 'splash.html'), 'utf8'); } catch {}
  const worker = (await import('./worker.mjs')).default;
  await (await import('./ppx.mjs')).init(env);   // inbounds / clients / subscriptions layer

  const server = http.createServer(async (req, res) => {
    try {
      const r = await worker.fetch(toRequest(req), env, ctx);
      res.statusCode = r.status;
      const enc = r.headers.get('content-encoding');
      r.headers.forEach((v, k) => {
        if (k === 'set-cookie' || k === 'transfer-encoding') return;
        if (enc && (k === 'content-encoding' || k === 'content-length')) return;
        res.setHeader(k, v);
      });
      const sc = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : [];
      if (sc.length) res.setHeader('set-cookie', sc);
      if (!r.body || req.method === 'HEAD') return res.end();
      const stream = Readable.fromWeb(r.body);
      stream.on('error', () => res.destroy());
      res.on('close', () => stream.destroy());
      stream.pipe(res);
    } catch (e) {
      logErr('request error: ' + (e && e.message));
      if (!res.headersSent) { res.statusCode = 502; res.setHeader('content-type', 'text/plain; charset=utf-8'); }
      res.end('Bad gateway');
    }
  });

  server.on('upgrade', async (req, socket, head) => {
    socket.on('error', () => {});
    try {
      const key = req.headers['sec-websocket-key'];
      if (String(req.headers.upgrade || '').toLowerCase() !== 'websocket' || !key) return socket.destroy();
      const r = await worker.fetch(toRequest(req), env, ctx);
      if (!r || r.status !== 101 || !r.webSocket) {
        const body = r && r.body ? Buffer.from(await r.arrayBuffer()) : Buffer.alloc(0);
        const hs = [`HTTP/1.1 ${r ? r.status : 404} ${http.STATUS_CODES[r ? r.status : 404] || 'Error'}`];
        if (r) r.headers.forEach((v, k) => { if (!['content-encoding', 'content-length', 'transfer-encoding'].includes(k)) hs.push(`${k}: ${v}`); });
        hs.push(`content-length: ${body.length}`, 'connection: close', '', '');
        socket.write(hs.join('\r\n')); socket.end(body);
        return;
      }
      const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
      const proto = r.headers.get('sec-websocket-protocol');
      socket.write(['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${accept}`, proto ? `Sec-WebSocket-Protocol: ${proto}` : null, '', ''].filter((x) => x !== null).join('\r\n'));
      attachSocket(r.webSocket.__server, socket, head);
    } catch (e) {
      logErr('upgrade error: ' + (e && e.message));
      socket.destroy();
    }
  });

  server.keepAliveTimeout = 65000;
  server.listen(PORT, '0.0.0.0', () => {
    log('');
    log('  Pars Proxy is running (Node ' + process.version + ')');
    log('  Port        : ' + PORT);
    log('  Panel       : http://<your-host>:' + PORT + '/panel');
    log('  Data folder : ' + DATA_DIR);
    log('  On first visit, open /panel to create the admin password.');
    log('');
  });
}

process.on('uncaughtException', (e) => logErr('uncaught: ' + (e && e.stack || e)));
process.on('unhandledRejection', (e) => logErr('unhandled: ' + (e && e.stack || e)));
main();
