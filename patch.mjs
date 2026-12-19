// Applies the Pars Proxy "Sanaei v3" patches to the original worker.mjs (idempotent from the pristine file).
import fs from 'node:fs';
const SRC = process.argv[2], DST = process.argv[3];
let s = fs.readFileSync(SRC, 'utf8');
const rep = (a, b, label) => { const n = s.split(a).length - 1; if (n !== 1) throw new Error(`patch "${label}" matched ${n} times`); s = s.replace(a, () => b); };

// ---------- engine: multi-client auth + traffic accounting ----------
rep('function parseVlessHeader(buffer, expectedUuid) {', 'function parseVlessHeader(buffer, expectedUuid, ppxResolve) {', 'vless sig');
rep(`  const isValidUser = clientUuid.toLowerCase() === expectedUuid.toLowerCase();
  if (!isValidUser) {
    return null;
  }`, `  let isValidUser = clientUuid.toLowerCase() === expectedUuid.toLowerCase();
  let ppxClient = null;
  if (!isValidUser && ppxResolve) { ppxClient = ppxResolve(clientUuid.toLowerCase()); isValidUser = !!ppxClient; }
  if (!isValidUser) {
    return null;
  }`, 'vless auth');
rep(`    version: version2,
    isValidUser,`, `    version: version2,
    ppxClient,
    isValidUser,`, 'vless ret');
rep('function parseTrojanHeader(buffer, expectedPassword) {', 'function parseTrojanHeader(buffer, expectedPassword, ppxResolve) {\n  let ppxClient = null;', 'trojan sig');
rep(`    isValidUser = clientHex === expectedSha224;
    cursor = 58;`, `    isValidUser = clientHex === expectedSha224;
    if (!isValidUser && ppxResolve) { ppxClient = ppxResolve(clientHex); isValidUser = !!ppxClient; }
    cursor = 58;`, 'trojan auth');
rep(`  const payload = buffer.subarray(cursor);
  return {
    isValidUser,
    command,`, `  const payload = buffer.subarray(cursor);
  return {
    ppxClient,
    isValidUser,
    command,`, 'trojan ret');

// WebSocket session
rep('serverWs.accept();\n  const ssRequest', 'serverWs.accept();\n  const ppxPath = new URL(request.url).pathname;\n  const ssRequest', 'ws path');
rep(': handleProxySession(serverWs, env2, earlyData)).catch', ': handleProxySession(serverWs, env2, earlyData, ppxPath)).catch', 'ws call');
rep('async function handleProxySession(ws, env2, earlyData) {\n  const settings = await getOrInitSettings(env2);', `async function handleProxySession(ws, env2, earlyData, ppxPath) {
  const settings = await getOrInitSettings(env2);
  const PP = globalThis.PPX; let acct = null;
  const resolveV = PP ? (u) => PP.auth("vless", u, ppxPath) : null;
  const resolveT = PP ? (h) => PP.auth("trojan", h, ppxPath) : null;`, 'session head');
rep(`    isClosed = true;
    if (socketWriter) {
      try {
        socketWriter.close().catch(() => {
        });`, `    isClosed = true;
    if (acct) acct.close();
    if (socketWriter) {
      try {
        socketWriter.close().catch(() => {
        });`, 'closeAll acct');
rep(`        const trojan = parseTrojanHeader(chunk, settings.trojanPassword);
        if (!trojan || !trojan.isValidUser) {
          console.warn("Trojan authentication failed or malformed header");
          closeAll(1008, "Auth Failed");
          return;
        }`, `        const trojan = parseTrojanHeader(chunk, settings.trojanPassword, resolveT);
        if (!trojan || !trojan.isValidUser) {
          console.warn("Trojan authentication failed or malformed header");
          closeAll(1008, "Auth Failed");
          return;
        }
        if (trojan.ppxClient) acct = PP.open(trojan.ppxClient);`, 'session trojan');
rep(`        const vless = parseVlessHeader(chunk, settings.vlessUuid);
        if (!vless || !vless.isValidUser) {
          console.warn("VLESS authentication failed or invalid UUID");
          closeAll(1008, "Auth Failed");
          return;
        }`, `        const vless = parseVlessHeader(chunk, settings.vlessUuid, resolveV);
        if (!vless || !vless.isValidUser) {
          console.warn("VLESS authentication failed or invalid UUID");
          closeAll(1008, "Auth Failed");
          return;
        }
        if (vless.ppxClient) acct = PP.open(vless.ppxClient);`, 'session vless');
rep(`      hasHandshaked = true;
      const canRelay = canFallback(settings);`, `      hasHandshaked = true;
      if (acct && initialPayload.length) acct.up(initialPayload.length);
      const canRelay = canFallback(settings);`, 'handshake count');
rep('pipeRemoteToWebSocket(remoteSocket.readable, ws, closeAll, !viaRelay && canRelay ? () => dial(true) : null);', 'pipeRemoteToWebSocket(remoteSocket.readable, ws, closeAll, !viaRelay && canRelay ? () => dial(true) : null, acct);', 'pipe call');
rep(`    } else {
      if (socketWriter) {
        try {
          await socketWriter.write(chunk);`, `    } else {
      if (acct) { acct.up(chunk.length); if (!acct.ok()) { closeAll(1008, "Quota/Expired"); return; } }
      if (socketWriter) {
        try {
          await socketWriter.write(chunk);`, 'upstream count');
rep('async function pipeRemoteToWebSocket(readable, ws, onClose, retryIfEmpty = null) {', 'async function pipeRemoteToWebSocket(readable, ws, onClose, retryIfEmpty = null, acct = null) {', 'pipe sig');
rep(`      if (value && value.length > 0) {
        received = true;
        try {
          ws.send(value);`, `      if (value && value.length > 0) {
        received = true;
        if (acct) { acct.down(value.length); if (!acct.ok()) break; }
        try {
          ws.send(value);`, 'downstream count');

// XHTTP
rep(`    const trojan = parseTrojanHeader(firstChunk, settings.trojanPassword);
    if (!trojan || !trojan.isValidUser || trojan.command !== 1) {
      return new Response("Trojan Auth Failed", { status: 403 });
    }`, `    const trojan = parseTrojanHeader(firstChunk, settings.trojanPassword, PP ? (h) => PP.auth("trojan", h, xPath) : null);
    if (!trojan || !trojan.isValidUser || trojan.command !== 1) {
      return new Response("Trojan Auth Failed", { status: 403 });
    }
    if (trojan.ppxClient) xAcct = PP.open(trojan.ppxClient);`, 'xhttp trojan');
rep(`    const vless = parseVlessHeader(firstChunk, settings.vlessUuid);
    if (!vless || !vless.isValidUser || vless.command !== 1) {
      return new Response("VLESS Auth Failed", { status: 403 });
    }`, `    const vless = parseVlessHeader(firstChunk, settings.vlessUuid, PP ? (u) => PP.auth("vless", u, xPath) : null);
    if (!vless || !vless.isValidUser || vless.command !== 1) {
      return new Response("VLESS Auth Failed", { status: 403 });
    }
    if (vless.ppxClient) xAcct = PP.open(vless.ppxClient);`, 'xhttp vless');
rep(`async function handleXhttpProxy(request, env2, ctx) {
  const settings = await getOrInitSettings(env2);`, `async function handleXhttpProxy(request, env2, ctx) {
  const settings = await getOrInitSettings(env2);
  const PP = globalThis.PPX; const xPath = new URL(request.url).pathname; let xAcct = null;`, 'xhttp head');
rep(`    const writer = socket.writable.getWriter();
    if (initialPayload.length > 0) {
      await writer.write(initialPayload);
    }`, `    const writer = socket.writable.getWriter();
    if (xAcct && initialPayload.length) xAcct.up(initialPayload.length);
    if (initialPayload.length > 0) {
      await writer.write(initialPayload);
    }`, 'xhttp init');
rep(`          if (value && value.length > 0) {
            await writer.write(value);
          }`, `          if (value && value.length > 0) {
            if (xAcct) { xAcct.up(value.length); if (!xAcct.ok()) break; }
            await writer.write(value);
          }`, 'xhttp up');
rep(`      transform(chunk, controller) {
        controller.enqueue(chunk);
      }
    });
    const relay`, `      transform(chunk, controller) {
        if (xAcct) { xAcct.down(chunk.length); if (!xAcct.ok()) { controller.terminate(); return; } }
        controller.enqueue(chunk);
      },
      flush() { if (xAcct) xAcct.close(); }
    });
    const relay`, 'xhttp down');

// ---------- routing ----------
rep('|| pathname === xhttpConfiguredPath;', '|| pathname === xhttpConfiguredPath || (globalThis.PPX && globalThis.PPX.isWsPath(pathname));', 'isMatchedWs');

rep('        const xhttpConfiguredPath = (settings.xhttpPath || "/bk-xhttp").replace(/\\/+$/, "") || "/bk-xhttp";\n', '        const xhttpConfiguredPath = (settings.xhttpPath || "/bk-xhttp").replace(/\\/+$/, "") || "/bk-xhttp";\n        if (globalThis.PPX) { const ppxRes = await globalThis.PPX.handle(request, env2, ctx, url, pathname); if (ppxRes) return ppxRes; }\n', 'ppx handle');
rep('if (request.method === "POST" && (pathname === xhttpConfiguredPath || pathname === "/bk-xhttp" || pathname === "/wd-xhttp")) {\n          if (!settings.xhttpEnabled)', 'if (request.method === "POST" && (pathname === xhttpConfiguredPath || pathname === "/bk-xhttp" || pathname === "/wd-xhttp" || (globalThis.PPX && globalThis.PPX.isXhttpPath(pathname)))) {\n          if (!settings.xhttpEnabled && !(globalThis.PPX && globalThis.PPX.isXhttpPath(pathname)))', 'xhttp route');

// export internals for ppx.mjs
rep('export {\n  src_default as default,', `globalThis.__PPW = {
  getOrInitSettings, ppHostInfo, escapeHtml,
  async isAuthed(request, env2) { try { const t = getSessionCookie(request); if (!t) return false; return !!(await verifySessionToken(t, env2)); } catch { return false; } }
};
export {
  src_default as default,`, 'exports');

// ---------- strip heavy assets & old CSS ----------
const cutTpl = (startMarker, repl) => { const i = s.indexOf(startMarker); if (i < 0) throw new Error('marker ' + startMarker); let j = i + startMarker.length; while (j < s.length) { if (s[j] === '\\') { j += 2; continue; } if (s[j] === '`') break; j++; } s = s.slice(0, i) + repl + s.slice(j + 1); };
cutTpl('BASE_STYLES = `', 'BASE_STYLES = "";');
cutTpl('MASCOT_SVG = `', 'MASCOT_SVG = `<img class="html-light-logo" src="/assets/logo-dark.svg" alt="Pars Proxy"><img class="html-dark-logo" src="/assets/logo.svg" alt="Pars Proxy">`;');
{ const m = s.match(/THEME_BG_DATA_URIS = \{[\s\S]*?\n\};/); if (!m) throw new Error('bg uris'); s = s.replace(m[0], () => 'THEME_BG_DATA_URIS = {};'); }

// ---------- layout head: theme script + stylesheet ----------
{
  const a = s.indexOf("<script>\n    (function() {\n      try {\n        var THEMES = ['theme-1'");
  const bEnd = '${BASE_STYLES}\n  </style>';
  const b = s.indexOf(bEnd);
  if (a < 0 || b < 0) throw new Error('head block');
  s = s.slice(0, a) + `<script>(function(){try{var t=localStorage.getItem('ppx-theme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');var r=document.documentElement;r.classList.toggle('dark',t!=='light');r.classList.toggle('ultra',t==='ultra');r.setAttribute('data-theme',t==='light'?'light':'dark')}catch(e){}})();</script>
  <link rel="icon" type="image/svg+xml" href="/assets/logo-dark.svg">
  <link rel="preload" href="/assets/fonts/RokhFaNum-Black.woff" as="font" type="font/woff" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap">
  <link rel="stylesheet" href="/assets/ppx.css?v=6">
  <script src="/assets/qr.js"><\/script>` + s.slice(b + bEnd.length);
}
rep('<html lang="en" id="htmlRoot">', '<html lang="fa" dir="rtl" id="htmlRoot">', 'html tag');

// ---------- splash ----------
{
  const a = s.indexOf('<style>\n#pp-splash{');
  const endMark = "},4700)})();</script>";
  const b = s.indexOf(endMark, a);
  if (a < 0 || b < 0) throw new Error('splash');
  s = s.slice(0, a) + '${globalThis.PPX_SPLASH || ""}' + s.slice(b + endMark.length);
}

// ---------- icon sprite ----------
rep('</symbol></defs></svg>', `</symbol>
<symbol id="ic-users" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"/></symbol>
<symbol id="ic-server" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/></symbol>
<symbol id="ic-cpu" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></symbol>
<symbol id="ic-mem" viewBox="0 0 24 24"><rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 11v2M10 11v2M14 11v2M18 11v2M6 17v3M18 17v3"/></symbol>
<symbol id="ic-hdd" viewBox="0 0 24 24"><path d="M22 12H2M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.7 4H7.3a2 2 0 0 0-1.8 1.1zM6 16h.01M10 16h.01"/></symbol>
<symbol id="ic-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
<symbol id="ic-edit" viewBox="0 0 24 24"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></symbol>
<symbol id="ic-trash" viewBox="0 0 24 24"><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6"/></symbol>
<symbol id="ic-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></symbol>
<symbol id="ic-moon" viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></symbol>
</defs></svg>`, 'sprite');

// ---------- dashboard: brand, nav, header, panes ----------
rep('<div class="brand-tagline">Secure &bull; Fast &bull; Private</div>', '<div class="brand-tagline">پنل مدیریت پروکسی</div>', 'tagline');
{
  const a = s.indexOf('<button type="button" id="nav-overview"');
  const bEnd = '</button>';
  const b = s.indexOf(bEnd, a) + bEnd.length;
  const nb = (id, icon, label, tag) => `<button type="button" id="nav-${id}" onclick="switchTab('${id}')" class="nav-btn \${initialTab === "${id}" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-${icon}"/></svg></span>
            <span>${label}</span>${tag ? `<span class="nav-tag">${tag}</span>` : ''}
          </button>`;
  s = s.slice(0, a) + [nb('overview', 'chart', 'نمای کلی'), nb('inbounds', 'server', 'اینباندها', '…'), nb('clients', 'users', 'کاربران', '…'), nb('subset', 'link', 'تنظیمات اشتراک'),
    '<div class="nav-section">ابزارها و پیکربندی</div>', nb('legacy', 'bolt', 'ابزارها و DoH')].join('\n          ') + s.slice(b);
}
rep('<section id="tab-overview" class="tab-pane ${initialTab === "overview" ? "active" : ""}">', `<section id="tab-overview" class="tab-pane \${initialTab === "overview" ? "active" : ""}"><div class="empty">در حال بارگذاری…</div></section>
      <section id="tab-inbounds" class="tab-pane \${initialTab === "inbounds" ? "active" : ""}"></section>
      <section id="tab-clients" class="tab-pane \${initialTab === "clients" ? "active" : ""}"></section>
      <section id="tab-subset" class="tab-pane \${initialTab === "subset" ? "active" : ""}"></section>
      <section id="tab-legacy" class="tab-pane \${initialTab === "legacy" ? "active" : ""}">`, 'panes');
{
  const a = s.indexOf('<div class="theme-pill-control">');
  const bm = '<button type="button" id="headerUpdateBtn"';
  const b = s.indexOf(bm, a);
  if (a < 0 || b < 0) throw new Error('header');
  s = s.slice(0, a) + '<button type="button" class="theme-btn" id="ppxThemeBtn" title="تغییر تم"></button>\n          ' + s.slice(b);
}
rep('<div class="drawer-backdrop" id="drawerBackdrop" onclick="closeSidebar()"></div>', '<div class="drawer-backdrop" id="drawerBackdrop" onclick="closeSidebar()"></div>\n  <script src="/panel/ppx.js" defer><\\/script>', 'ppx script');
rep("if (tabName === 'logs' && typeof loadSecLog === 'function') loadSecLog();", "if (tabName === 'logs' && typeof loadSecLog === 'function') loadSecLog();\n      if (window.PPX_UI) window.PPX_UI.onTab(tabName);", 'switchTab hook');
rep("const headings = {\n        overview: { icon: '<svg class=\"ic\"><use href=\"#ic-chart\"/></svg>', title: 'System Dashboard', sub: 'Pastel proxy command center & live tunnel stats' },",
  `const headings = {
        overview: { icon: '<svg class="ic"><use href="#ic-chart"/></svg>', title: 'نمای کلی', sub: 'وضعیت زنده‌ی سرور، ترافیک و کاربران' },
        inbounds: { icon: '<svg class="ic"><use href="#ic-server"/></svg>', title: 'اینباندها', sub: 'مسیرها و پروتکل‌های اتصال این سرور' },
        clients: { icon: '<svg class="ic"><use href="#ic-users"/></svg>', title: 'کاربران', sub: 'حجم، انقضا و اشتراک هر کاربر' },
        subset: { icon: '<svg class="ic"><use href="#ic-link"/></svg>', title: 'تنظیمات اشتراک', sub: 'نام‌گذاری، اعلان، آدرس لینک‌ها و پشتیبان‌گیری' },
        legacy: { icon: '<svg class="ic"><use href="#ic-bolt"/></svg>', title: 'ابزارها و DoH', sub: 'تست DoH و دسترسی سریع' },`, 'headings');
rep("const validTabs = ['overview', 'warp',", "const validTabs = ['overview', 'inbounds', 'clients', 'subset', 'legacy', 'warp',", 'validTabs');
rep('    overview: "overview",\n    password: "settings",', '    overview: "overview",\n    inbounds: "inbounds",\n    clients: "clients",\n    subset: "subset",\n    legacy: "legacy",\n    password: "settings",', 'tab routes');

fs.writeFileSync(DST, s);
console.log('patched ok', s.length);
