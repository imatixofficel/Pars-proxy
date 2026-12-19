/* Pars Proxy — panel UI (Sanaei v3 style). Vanilla JS, RTL/Persian. */
(function () {
  'use strict';
  var S = { settings: {}, inbounds: [], clients: [], status: null, origin: location.origin, sel: new Set(), q: '', cf: 'all', iq: '' };
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var ic = function (n) { return '<svg class="ic"><use href="#ic-' + n + '"/></svg>'; };
  var GB = 1073741824, DAY = 86400000;
  var fa = function (n) { return String(n).replace(/\d/g, function (d) { return '۰۱۲۳۴۵۶۷۸۹'[d]; }); };
  function bytes(n) { n = +n || 0; var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i === 0 ? n.toFixed(0) : n >= 100 ? n.toFixed(0) : n.toFixed(2)) + ' ' + u[i]; }
  function dur(s) { var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : m + 'm'; }
  function jdate(ms) { try { return new Intl.DateTimeFormat('fa-IR-u-ca-persian', { year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ms)); } catch (e) { return new Date(ms).toLocaleDateString(); } }
  function toast(m) { if (typeof window.showToast === 'function') return window.showToast(m); var t = $('#toast'); if (!t) return alert(m); t.firstElementChild && (t.firstElementChild.textContent = m); t.classList.add('show'); setTimeout(function () { t.classList.remove('show'); }, 2000); }
  function copy(t) { if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(function () { toast('کپی شد ✓'); }); else { var a = document.createElement('textarea'); a.value = t; a.style.position = 'fixed'; document.body.appendChild(a); a.select(); try { document.execCommand('copy'); } catch (e) { } a.remove(); toast('کپی شد ✓'); } }
  async function api(route, body) {
    var o = body === undefined ? { headers: { 'x-requested-with': 'pars' } } : { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'pars' }, body: JSON.stringify(body) };
    var r = await fetch('/panel/api/' + route, o); if (r.status === 401) { location.href = '/panel'; throw new Error('401'); }
    var j = await r.json(); if (!j.ok) { toast('⚠ ' + (j.error || 'خطا')); throw new Error(j.error); } return j;
  }
  async function refresh(keep) { var j = await api('state'); S.settings = j.settings; S.inbounds = j.inbounds; S.clients = j.clients; S.status = j.status; S.origin = j.origin; S.legacy = j.legacyPath; if (!keep) renderAll(); else renderAll(); }
  function active() { var p = document.querySelector('.tab-pane.active'); return p ? p.id.replace('tab-', '') : ''; }

  /* ---------- modal helper ---------- */
  function modal(title, body, foot, wide) {
    var m = document.createElement('div'); m.className = 'modal-backdrop ppx-modal show';
    m.innerHTML = '<div class="modal-card"' + (wide ? ' style="max-width:760px"' : '') + '><div class="ppx-modal-h"><h3>' + title + '</h3><button class="ic-btn" data-x>' + ic('x') + '</button></div><div class="ppx-modal-b">' + body + '</div>' + (foot ? '<div class="ppx-modal-f">' + foot + '</div>' : '') + '</div>';
    var close = function () { m.remove(); }; m.addEventListener('mousedown', function (e) { if (e.target === m) close(); }); m.querySelector('[data-x]').onclick = close;
    document.body.appendChild(m); m.close = close; return m;
  }
  function confirmBox(msg, ok) { var m = modal('تأیید', '<p style="font-size:14px">' + esc(msg) + '</p>', '<button class="btn btn-secondary" data-n>انصراف</button><button class="btn btn-danger" data-y>تأیید</button>'); m.querySelector('[data-n]').onclick = m.close; m.querySelector('[data-y]').onclick = function () { m.close(); ok(); }; }
  function field(label, html, cls, hint) { return '<div class="form-group ' + (cls || '') + '"><label class="form-label">' + label + '</label>' + html + (hint ? '<div class="ppx-hint">' + hint + '</div>' : '') + '</div>'; }
  function sw(id, on) { return '<label class="switch"><input type="checkbox" id="' + id + '"' + (on ? ' checked' : '') + '><i></i></label>'; }
  function opts(arr, cur) { return arr.map(function (a) { return '<option value="' + a[0] + '"' + (String(a[0]) === String(cur) ? ' selected' : '') + '>' + a[1] + '</option>'; }).join(''); }

  /* ---------- charts ---------- */
  function spark(vals, color, max) {
    var w = 400, h = 120, n = vals.length; if (n < 2) return '<svg class="chart" viewBox="0 0 400 120"></svg>';
    var mx = max || Math.max.apply(null, vals.concat([1])) * 1.15; var pts = vals.map(function (v, i) { return [(i / (n - 1)) * w, h - (v / mx) * (h - 8) - 4]; });
    var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ');
    return '<svg class="chart" viewBox="0 0 400 120" preserveAspectRatio="none"><path d="' + d + ' L400 120 L0 120Z" fill="' + color + '" opacity=".1"/><path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round"/></svg>';
  }

  /* ---------- Overview ---------- */
  function renderOverview() {
    var el = $('#tab-overview'); if (!el || !S.status) return; var s = S.status, c = s.counts;
    var memP = Math.round(s.mem.used / s.mem.total * 100), diskP = s.disk ? Math.round((1 - s.disk.free / s.disk.total) * 100) : 0;
    var bar = function (p) { return '<div class="bar' + (p > 90 ? ' err' : p > 75 ? ' warn' : '') + '"><i style="width:' + p + '%"></i></div>'; };
    var first = S.clients[0];
    el.innerHTML =
      '<div class="stat-grid">' +
      '<div class="stat"><div class="stat-h"><span>پردازنده</span>' + ic('cpu') + '</div><div class="stat-v">' + fa(s.cpu) + '٪<small>' + fa(s.cores) + ' هسته</small></div>' + bar(s.cpu) + '</div>' +
      '<div class="stat"><div class="stat-h"><span>حافظه</span>' + ic('mem') + '</div><div class="stat-v">' + fa(memP) + '٪<small class="ltr">' + bytes(s.mem.used) + ' / ' + bytes(s.mem.total) + '</small></div>' + bar(memP) + '</div>' +
      (s.disk ? '<div class="stat"><div class="stat-h"><span>فضای ذخیره</span>' + ic('hdd') + '</div><div class="stat-v">' + fa(diskP) + '٪<small class="ltr">' + bytes(s.disk.total - s.disk.free) + ' / ' + bytes(s.disk.total) + '</small></div>' + bar(diskP) + '</div>' : '') +
      '<div class="stat"><div class="stat-h"><span>سرعت لحظه‌ای</span>' + ic('pulse') + '</div><div class="stat-v ltr" style="font-size:17px">↑ ' + bytes(s.speed.up) + '/s<br>↓ ' + bytes(s.speed.down) + '/s</div></div></div>' +
      '<div class="grid-main-right"><div class="card"><div class="card-title">' + ic('chart') + 'روند مصرف سیستم و ترافیک</div><div class="card-desc">پردازنده (مشکی) و سرعت دانلود (خاکستری) در ۱۵ دقیقه اخیر</div>' +
      '<div style="position:relative">' + spark(s.hist.map(function (h) { return h.down; }), 'var(--muted)') + '<div style="position:absolute;inset:0">' + spark(s.hist.map(function (h) { return h.cpu; }), 'var(--fg)', 100) + '</div></div></div>' +
      '<div class="card"><div class="card-title">' + ic('server') + 'وضعیت پنل</div>' +
      '<div class="kv"><span>اینباندها</span><b>' + fa(c.inboundsOn) + ' / ' + fa(c.inbounds) + ' فعال</b></div>' +
      '<div class="kv"><span>کاربران</span><b>' + fa(c.clients) + ' (' + fa(c.active) + ' فعال)</b></div>' +
      '<div class="kv"><span>آنلاین</span><b><span class="dot ' + (s.online ? 'on' : '') + '"></span> ' + fa(s.online) + ' کاربر · ' + fa(s.sessions) + ' اتصال</b></div>' +
      '<div class="kv"><span>منقضی / تمام‌شده</span><b>' + fa(c.expired) + ' / ' + fa(c.depleted) + '</b></div>' +
      '<div class="kv"><span>کل ترافیک</span><b class="ltr">↑ ' + bytes(s.totals.up) + ' · ↓ ' + bytes(s.totals.down) + '</b></div>' +
      '<div class="kv"><span>آپتایم سرور / پنل</span><b class="ltr">' + dur(s.uptime) + ' / ' + dur(s.panelUptime) + '</b></div>' +
      '<div class="kv"><span>Node.js</span><b class="ltr">' + esc(s.node) + '</b></div>' +
      '<div class="kv"><span>سیستم</span><b class="ltr">' + esc(s.platform) + ' ' + esc(s.arch) + '</b></div></div></div>' +
      '<div class="quick-action-grid" style="margin-top:14px">' +
      tile('server', 'افزودن اینباند', 'مسیر و پروتکل جدید', "PPX_UI.editInbound()") + tile('users', 'افزودن کاربر', 'ساخت اشتراک جدید', "PPX_UI.editClient()") +
      (first ? tile('link', 'اشتراک ' + esc(first.email), 'نمایش لینک و QR', "PPX_UI.showClient('" + first.id + "')") : '') + tile('download', 'پشتیبان‌گیری', 'دانلود فایل JSON', "PPX_UI.backup()") + '</div>';
  }
  function tile(i, t, p, on) { return '<div class="action-tile" onclick="' + on + '"><div class="action-tile-icon">' + ic(i) + '</div><div class="action-tile-text"><h4>' + t + '</h4><p>' + p + '</p></div></div>'; }

  /* ---------- Inbounds ---------- */
  function renderInbounds() {
    var el = $('#tab-inbounds'); if (!el) return; var q = S.iq.toLowerCase();
    var list = S.inbounds.filter(function (i) { return !q || (i.remark + i.path + i.protocol).toLowerCase().indexOf(q) >= 0; });
    var rows = list.map(function (i) {
      var used = i.up + i.down, pct = i.totalGB > 0 ? Math.min(100, used / (i.totalGB * GB) * 100) : 0;
      return '<tr><td><b>' + esc(i.flag) + ' ' + esc(i.remark) + '</b><div class="ppx-hint ltr" style="text-align:start">' + esc(i.path) + '</div></td>' +
        '<td><span class="tag tag-dark">' + i.protocol.toUpperCase() + '</span> <span class="tag">' + i.network.toUpperCase() + '</span></td>' +
        '<td>' + fa(i.activeCount) + ' / ' + fa(i.clientCount) + (i.onlineCount ? ' <span class="dot on"></span>' : '') + '</td>' +
        '<td class="cell-usage ltr"><small><span>↑ ' + bytes(i.up) + '</span><span>↓ ' + bytes(i.down) + '</span></small><div class="bar"><i style="width:' + (i.totalGB > 0 ? pct : Math.min(100, used ? 18 : 0)) + '%"></i></div></td>' +
        '<td>' + sw('ib' + i.id, i.enable).replace('<input', '<input onchange="PPX_UI.toggleInbound(' + i.id + ')"') + '</td>' +
        '<td><div class="row-actions"><button class="ic-btn" title="ویرایش" onclick="PPX_UI.editInbound(' + i.id + ')">' + ic('edit') + '</button><button class="ic-btn" title="کپی" onclick="PPX_UI.cloneInbound(' + i.id + ')">' + ic('copy') + '</button><button class="ic-btn" title="ریست ترافیک" onclick="PPX_UI.resetInbound(' + i.id + ')">' + ic('refresh') + '</button><button class="ic-btn danger" title="حذف" onclick="PPX_UI.delInbound(' + i.id + ')">' + ic('trash') + '</button></div></td></tr>';
    }).join('');
    el.innerHTML = '<div class="toolbar"><button class="btn btn-primary" onclick="PPX_UI.editInbound()">' + ic('plus') + ' اینباند جدید</button><input class="form-control grow" placeholder="جستجو…" value="' + esc(S.iq) + '" oninput="PPX_UI.setIq(this.value)" style="max-width:280px"><span class="grow"></span><button class="btn btn-secondary" onclick="PPX_UI.resetInbound(0)">' + ic('refresh') + ' ریست همه</button></div>' +
      (list.length ? '<div class="table-wrap"><table><thead><tr><th>اینباند</th><th>پروتکل</th><th>کاربران</th><th>ترافیک</th><th>فعال</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="card empty">' + ic('server') + '<div>اینباندی وجود ندارد</div></div>') +
      '<p class="ppx-hint" style="margin-top:10px">هر اینباند یک مسیر اتصال مجزا روی همین سرور است. تعداد کانفیگ‌های اشتراک هر کاربر برابر با اینباندهای متصل به او است.</p>';
  }
  function editInbound(id) {
    var i = id ? S.inbounds.find(function (x) { return x.id === id; }) : { remark: '', flag: '', enable: true, protocol: 'vless', network: 'ws', path: '/' + Math.random().toString(36).slice(2, 8), security: 'auto', fp: '', alpn: '', address: '', port: 0, host: '', sni: '', totalGB: 0, expiryMs: 0, note: '' };
    var f = field('نام (Remark)', '<input class="form-control" id="f_remark" value="' + esc(i.remark) + '" placeholder="Germany">') + field('پرچم/ایموجی', '<input class="form-control" id="f_flag" value="' + esc(i.flag) + '" placeholder="🇩🇪">') +
      field('پروتکل', '<select class="form-control" id="f_protocol">' + opts([['vless', 'VLESS'], ['trojan', 'Trojan']], i.protocol) + '</select>') + field('ترنسپورت', '<select class="form-control" id="f_network">' + opts([['ws', 'WebSocket'], ['xhttp', 'XHTTP (stream-one)']], i.network) + '</select>') +
      field('مسیر (Path)', '<input class="form-control code-input" id="f_path" value="' + esc(i.path) + '">', 'full', 'برای هر اینباند باید یکتا باشد') +
      field('امنیت لینک', '<select class="form-control" id="f_security">' + opts([['auto', 'خودکار (طبق آدرس پنل)'], ['none', 'بدون TLS'], ['tls', 'TLS']], i.security) + '</select>') + field('حجم کل اینباند (GB)', '<input class="form-control" id="f_total" type="number" min="0" step="any" value="' + (i.totalGB || 0) + '">', '', '۰ = نامحدود') +
      '<details class="full" style="margin-bottom:14px"><summary style="cursor:pointer;font-weight:800;font-size:13px;margin-bottom:10px">تنظیمات پیشرفته (آدرس تمیز، SNI، Host)</summary><div class="ppx-form">' +
      field('آدرس سرور در لینک', '<input class="form-control code-input" id="f_address" value="' + esc(i.address) + '" placeholder="خالی = آدرس پنل">') + field('پورت در لینک', '<input class="form-control" id="f_port" type="number" value="' + (i.port || '') + '" placeholder="خودکار">') +
      field('Host header', '<input class="form-control code-input" id="f_host" value="' + esc(i.host) + '">') + field('SNI', '<input class="form-control code-input" id="f_sni" value="' + esc(i.sni) + '">') +
      field('Fingerprint', '<input class="form-control code-input" id="f_fp" value="' + esc(i.fp) + '" placeholder="chrome">') + field('ALPN', '<input class="form-control code-input" id="f_alpn" value="' + esc(i.alpn) + '" placeholder="http/1.1">') +
      field('یادداشت', '<input class="form-control" id="f_note" value="' + esc(i.note) + '">', 'full') + '</div></details>' +
      '<div class="setting-row full" style="grid-column:1/-1"><div class="setting-label-col"><div class="setting-title">فعال</div></div>' + sw('f_enable', i.enable) + '</div>' +
      (id ? '' : '<div class="setting-row full" style="grid-column:1/-1"><div class="setting-label-col"><div class="setting-title">افزودن به همه‌ی کاربران موجود</div></div>' + sw('f_all', true) + '</div>');
    var m = modal(id ? 'ویرایش اینباند' : 'اینباند جدید', '<div class="ppx-form">' + f + '</div>', '<button class="btn btn-secondary" data-n>انصراف</button><button class="btn btn-primary" data-y>ذخیره</button>');
    m.querySelector('[data-n]').onclick = m.close;
    m.querySelector('[data-y]').onclick = async function () {
      var g = function (k) { return m.querySelector('#f_' + k); };
      var body = { id: id || undefined, remark: g('remark').value, flag: g('flag').value, protocol: g('protocol').value, network: g('network').value, path: g('path').value, security: g('security').value, totalGB: +g('total').value || 0, address: g('address').value, port: +g('port').value || 0, host: g('host').value, sni: g('sni').value, fp: g('fp').value, alpn: g('alpn').value, note: g('note').value, enable: g('enable').checked, attachAll: g('all') ? g('all').checked : false };
      await api('inbounds/save', body); m.close(); toast('ذخیره شد'); refresh();
    };
  }

  /* ---------- Clients ---------- */
  function stTag(c) { var m = { active: ['tag-ok', 'فعال'], unlimited: ['tag-ok', 'نامحدود'], disabled: ['tag-dim', 'غیرفعال'], expired: ['tag-err', 'منقضی'], depleted: ['tag-err', 'حجم تمام'] }[c.status]; return '<span class="tag ' + m[0] + '">' + m[1] + '</span>'; }
  function renderClients() {
    var el = $('#tab-clients'); if (!el) return; var q = S.q.toLowerCase();
    var list = S.clients.filter(function (c) { return (!q || (c.email + c.comment + c.subId).toLowerCase().indexOf(q) >= 0) && (S.cf === 'all' || (S.cf === 'online' ? c.online : S.cf === 'active' ? (c.status === 'active' || c.status === 'unlimited') : c.status === S.cf)); });
    var rows = list.map(function (c) {
      var pct = c.totalGB > 0 ? Math.min(100, c.used / (c.totalGB * GB) * 100) : 0;
      var exp = c.expiryMs > 0 ? jdate(c.expiryMs) + ' <small class="ppx-hint">(' + fa(c.daysLeft) + ' روز)</small>' : c.expiryMs < 0 ? 'از اولین اتصال · ' + fa(c.daysLeft) + ' روز' : '∞';
      return '<tr><td><input type="checkbox" ' + (S.sel.has(c.id) ? 'checked' : '') + ' onchange="PPX_UI.pick(\'' + c.id + '\',this.checked)"></td>' +
        '<td><b><span class="dot ' + (c.online ? 'on' : '') + '"></span> ' + esc(c.email) + '</b><div class="ppx-hint">' + esc(c.comment || '') + '</div></td><td>' + stTag(c) + '</td>' +
        '<td><span class="tag">' + fa(c.inboundIds.length) + ' اینباند</span></td>' +
        '<td class="cell-usage ltr"><small><span>' + bytes(c.used) + '</span><span>' + (c.totalGB > 0 ? bytes(c.totalGB * GB) : '∞') + '</span></small><div class="bar ' + (pct > 90 ? 'err' : pct > 75 ? 'warn' : '') + '"><i style="width:' + (c.totalGB > 0 ? pct : (c.used ? 12 : 0)) + '%"></i></div></td>' +
        '<td>' + exp + '</td><td>' + sw('cl' + c.id, c.enable).replace('<input', '<input onchange="PPX_UI.toggleClient(\'' + c.id + '\')"') + '</td>' +
        '<td><div class="row-actions"><button class="ic-btn" title="لینک و QR" onclick="PPX_UI.showClient(\'' + c.id + '\')">' + ic('qr') + '</button><button class="ic-btn" title="ویرایش" onclick="PPX_UI.editClient(\'' + c.id + '\')">' + ic('edit') + '</button><button class="ic-btn" title="ریست ترافیک" onclick="PPX_UI.resetClient(\'' + c.id + '\')">' + ic('refresh') + '</button><button class="ic-btn danger" title="حذف" onclick="PPX_UI.delClients([\'' + c.id + '\'])">' + ic('trash') + '</button></div></td></tr>';
    }).join('');
    var cnt = S.sel.size;
    el.innerHTML = '<div class="toolbar"><button class="btn btn-primary" onclick="PPX_UI.editClient()">' + ic('plus') + ' کاربر جدید</button><button class="btn btn-secondary" onclick="PPX_UI.bulk()">' + ic('layers') + ' ساخت گروهی</button>' +
      '<input class="form-control grow" placeholder="جستجو نام / یادداشت / subId…" value="' + esc(S.q) + '" oninput="PPX_UI.setQ(this.value)" style="max-width:300px"><select class="form-control" style="width:auto" onchange="PPX_UI.setCf(this.value)">' + opts([['all', 'همه'], ['online', 'آنلاین'], ['active', 'فعال'], ['expired', 'منقضی'], ['depleted', 'حجم تمام'], ['disabled', 'غیرفعال']], S.cf) + '</select></div>' +
      (cnt ? '<div class="toolbar"><span class="tag tag-dark">' + fa(cnt) + ' انتخاب</span><button class="btn btn-secondary btn-sm" onclick="PPX_UI.attach()">اتصال به اینباند</button><button class="btn btn-secondary btn-sm" onclick="PPX_UI.resetSel()">ریست ترافیک</button><button class="btn btn-danger btn-sm" onclick="PPX_UI.delClients([...PPX_UI.sel()])">حذف انتخاب‌شده‌ها</button></div>' : '') +
      (list.length ? '<div class="table-wrap"><table><thead><tr><th style="width:34px"><input type="checkbox" onchange="PPX_UI.pickAll(this.checked)"></th><th>کاربر</th><th>وضعیت</th><th>اینباند</th><th>مصرف</th><th>انقضا</th><th>فعال</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="card empty">' + ic('users') + '<div>کاربری یافت نشد</div></div>');
  }
  function editClient(id) {
    var c = id ? S.clients.find(function (x) { return x.id === id; }) : { email: '', enable: true, totalGB: 0, expiryMs: 0, comment: '', inboundIds: S.inbounds.map(function (i) { return i.id; }), uuid: '', password: '', subId: '', resetDays: 0 };
    var days = c.expiryMs > 0 ? Math.max(1, Math.ceil((c.expiryMs - Date.now()) / DAY)) : c.expiryMs < 0 ? Math.ceil(-c.expiryMs / DAY) : '';
    var ibs = S.inbounds.map(function (i) { return '<label style="display:flex;gap:8px;align-items:center;padding:6px 10px;border:1px solid var(--border);border-radius:9px;cursor:pointer"><input type="checkbox" value="' + i.id + '"' + (c.inboundIds.indexOf(i.id) >= 0 ? ' checked' : '') + '><span>' + esc(i.flag) + ' ' + esc(i.remark) + ' <small class="tag">' + i.protocol + '</small></span></label>'; }).join('');
    var f = field('نام کاربر', '<input class="form-control" id="c_email" value="' + esc(c.email) + '" placeholder="user1">') + field('یادداشت', '<input class="form-control" id="c_comment" value="' + esc(c.comment) + '">') +
      field('حجم (GB)', '<input class="form-control" id="c_total" type="number" min="0" step="any" value="' + (c.totalGB || 0) + '">', '', '۰ = نامحدود') + field('مدت اعتبار (روز)', '<input class="form-control" id="c_days" type="number" min="0" value="' + days + '" placeholder="نامحدود">', '', id && c.expiryMs > 0 ? 'با تغییر، از «اکنون» محاسبه می‌شود' : '') +
      '<div class="setting-row" style="grid-column:1/-1"><div class="setting-label-col"><div class="setting-title">شروع اعتبار از اولین اتصال</div><div class="setting-subtitle">زمان انقضا بعد از اولین استفاده شروع می‌شود</div></div>' + sw('c_first', c.expiryMs < 0) + '</div>' +
      field('ریست خودکار ترافیک (روز)', '<input class="form-control" id="c_reset" type="number" min="0" value="' + (c.resetDays || 0) + '">', '', '۰ = غیرفعال') + '<div class="form-group"><label class="form-label">فعال</label>' + sw('c_enable', c.enable) + '</div>' +
      '<div class="form-group full"><label class="form-label">اینباندهای متصل (هر کدام = یک کانفیگ در اشتراک)</label><div id="c_ibs" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:6px">' + ibs + '</div></div>' +
      (id ? '<details class="full"><summary style="cursor:pointer;font-weight:800;font-size:13px;margin-bottom:10px">اعتبارنامه‌ها</summary><div class="ppx-form">' + field('UUID (VLESS)', '<input class="form-control code-input" id="c_uuid" value="' + esc(c.uuid) + '">') + field('Password (Trojan)', '<input class="form-control code-input" id="c_pass" value="' + esc(c.password) + '">') + field('Sub ID', '<input class="form-control code-input" id="c_sub" value="' + esc(c.subId) + '">', 'full') + '</div></details>' : '');
    var m = modal(id ? 'ویرایش کاربر' : 'کاربر جدید', '<div class="ppx-form">' + f + '</div>', '<button class="btn btn-secondary" data-n>انصراف</button><button class="btn btn-primary" data-y>ذخیره</button>');
    m.querySelector('[data-n]').onclick = m.close;
    m.querySelector('[data-y]').onclick = async function () {
      var g = function (k) { return m.querySelector('#c_' + k); }; var d = +g('days').value || 0;
      var body = { id: id || undefined, email: g('email').value, comment: g('comment').value, totalBytes: (+g('total').value || 0) * GB, enable: g('enable').checked, resetDays: +g('reset').value || 0, startOnFirstUse: g('first').checked,
        inboundIds: [].slice.call(m.querySelectorAll('#c_ibs input:checked')).map(function (x) { return +x.value; }) };
      if (d > 0) body.expiryDays = d; else body.expiryMs = 0;
      if (id) { body.uuid = g('uuid').value; body.password = g('pass').value; body.subId = g('sub').value; }
      await api('clients/save', body); m.close(); toast('ذخیره شد'); refresh();
    };
  }
  function bulk() {
    var m = modal('ساخت گروهی کاربر', '<div class="ppx-form">' + field('پیشوند نام', '<input class="form-control" id="b_p" value="user">') + field('تعداد', '<input class="form-control" id="b_n" type="number" min="1" max="500" value="10">') + field('حجم هر کاربر (GB)', '<input class="form-control" id="b_g" type="number" min="0" step="any" value="0">') + field('اعتبار (روز)', '<input class="form-control" id="b_d" type="number" min="0" value="30">') + '</div><p class="ppx-hint">همه‌ی اینباندهای فعلی به کاربران جدید متصل می‌شود.</p>', '<button class="btn btn-secondary" data-n>انصراف</button><button class="btn btn-primary" data-y>ساخت</button>');
    m.querySelector('[data-n]').onclick = m.close;
    m.querySelector('[data-y]').onclick = async function () { var g = function (k) { return m.querySelector('#b_' + k).value; }; var r = await api('clients/bulk', { prefix: g('p'), count: +g('n'), totalGB: +g('g'), expiryDays: +g('d') }); m.close(); toast(fa(r.created) + ' کاربر ساخته شد'); refresh(); };
  }
  function attach() {
    var ibs = S.inbounds.map(function (i) { return '<label style="display:flex;gap:8px;align-items:center;padding:6px 10px;border:1px solid var(--border);border-radius:9px"><input type="checkbox" value="' + i.id + '"><span>' + esc(i.flag) + ' ' + esc(i.remark) + ' · ' + i.protocol + '</span></label>'; }).join('');
    var m = modal('اتصال به اینباند', field('عملیات', '<select class="form-control" id="a_mode">' + opts([['add', 'افزودن'], ['remove', 'حذف'], ['set', 'جایگزینی کامل']], 'add') + '</select>') + '<div id="a_ibs" style="display:grid;gap:6px">' + ibs + '</div>', '<button class="btn btn-secondary" data-n>انصراف</button><button class="btn btn-primary" data-y>اعمال</button>');
    m.querySelector('[data-n]').onclick = m.close;
    m.querySelector('[data-y]').onclick = async function () { await api('clients/attach', { ids: [...S.sel], mode: m.querySelector('#a_mode').value, inboundIds: [].slice.call(m.querySelectorAll('#a_ibs input:checked')).map(function (x) { return +x.value; }) }); m.close(); toast('انجام شد'); refresh(); };
  }
  function showClient(id) {
    var c = S.clients.find(function (x) { return x.id === id; }); if (!c) return;
    var u = c.subUrl, pct = c.totalGB > 0 ? Math.min(100, c.used / (c.totalGB * GB) * 100) : 0;
    var cfgs = c.links.map(function (l, i) { return '<div class="kv" style="align-items:center"><span style="color:var(--text)"><b>' + esc(l.remark) + '</b> <span class="tag">' + l.protocol + '</span></span><span class="row-actions"><button class="ic-btn" onclick="PPX_UI.qr(' + "'" + id + "'," + i + ')">' + ic('qr') + '</button><button class="ic-btn" onclick="PPX_UI.cp(' + "'" + id + "'," + i + ')">' + ic('copy') + '</button></span></div>'; }).join('') || '<div class="empty">اینباندی متصل نیست</div>';
    var body = '<div style="display:grid;grid-template-columns:1fr auto;gap:16px;align-items:center"><div><div style="margin-bottom:8px">' + stTag(c) + ' <span class="tag">' + (c.online ? 'آنلاین' : 'آفلاین') + '</span></div>' +
      '<div class="kv"><span>مصرف</span><b class="ltr">' + bytes(c.used) + ' / ' + (c.totalGB > 0 ? bytes(c.totalGB * GB) : '∞') + '</b></div><div class="bar" style="margin:6px 0 10px"><i style="width:' + pct + '%"></i></div>' +
      '<div class="kv"><span>انقضا</span><b>' + (c.expiryMs > 0 ? jdate(c.expiryMs) : c.expiryMs < 0 ? 'از اولین اتصال' : '∞') + '</b></div></div><div class="hero-qr" style="width:150px;height:150px">' + (window.ppQr ? ppQr.svg(u) : '') + '</div></div>' +
      '<div style="margin-top:14px">' + urlRow('لینک اشتراک', u) + urlRow('Clash / Meta', u + '/clash') + urlRow('Sing-box', u + '/singbox') + '</div><div class="card-title" style="margin-top:14px">' + ic('layers') + 'کانفیگ‌ها (' + fa(c.links.length) + ')</div>' + cfgs;
    modal('اشتراک ' + esc(c.email), body, '<a class="btn btn-secondary" href="' + u + '?format=page" target="_blank">' + ic('external') + ' صفحه‌ی اشتراک</a><button class="btn btn-secondary" onclick="PPX_UI.cpAll(\'' + id + '\')">' + ic('copy') + ' کپی همه‌ی کانفیگ‌ها</button><button class="btn btn-primary" onclick="PPX_UI.cpText(\'' + u + '\')">' + ic('copy') + ' کپی لینک</button>', true);
  }
  function urlRow(l, u) { return '<div class="form-group" style="margin-bottom:8px"><label class="form-label">' + l + '</label><div class="copy-wrapper"><input class="form-control code-input" readonly value="' + esc(u) + '" onclick="this.select()"><button class="ic-btn" onclick="PPX_UI.cpText(\'' + u + '\')">' + ic('copy') + '</button></div></div>'; }

  /* ---------- Subscription settings ---------- */
  function renderSubset() {
    var el = $('#tab-subset'); if (!el) return; var s = S.settings;
    var row = function (t, d, ctl) { return '<div class="setting-row"><div class="setting-label-col"><div class="setting-title">' + t + '</div><div class="setting-subtitle">' + d + '</div></div><div class="setting-control-col">' + ctl + '</div></div>'; };
    el.innerHTML = '<div class="grid-2col"><div class="card"><div class="card-title">' + ic('link') + 'تنظیمات اشتراک</div><div class="card-desc">دقیقاً مثل سنایی: هر کاربر یک لینک /sub/&lt;subId&gt; دارد.</div>' +
      field('عنوان پروفایل', '<input class="form-control" id="s_title" value="' + esc(s.title) + '">') + field('پیام اعلان (Announce)', '<input class="form-control" id="s_announce" value="' + esc(s.announce) + '">') + field('لینک پشتیبانی', '<input class="form-control code-input" id="s_support" value="' + esc(s.supportUrl) + '">') + field('بروزرسانی خودکار (ساعت)', '<input class="form-control" id="s_hours" type="number" min="1" value="' + s.updateHours + '">') +
      '<div class="setting-group">' + row('کانفیگ وضعیت (بالای لیست)', 'نام، حجم باقی‌مانده و روز باقی‌مانده', sw('s_info', s.infoConfig)) + row('کانفیگ اعلان', 'نمایش پیام اعلان به‌صورت یک کانفیگ', sw('s_ann', s.announceConfig)) + row('درج حجم/روز در نام هر کانفیگ', 'مثلاً Germany | 1.2 GB | 17d', sw('s_rem', s.remarkInfo)) + row('نمایش برنامه‌ها در صفحه‌ی اشتراک', '', sw('s_apps', s.showApps)) + '</div></div>' +
      '<div class="card"><div class="card-title">' + ic('globe') + 'آدرس‌دهی لینک‌ها</div><div class="card-desc">در حالت عادی از آدرس همین پنل استفاده می‌شود.</div>' +
      field('آدرس سرور (دامنه یا IP تمیز)', '<input class="form-control code-input" id="s_host" value="' + esc(s.publicHost) + '" placeholder="خالی = آدرس فعلی">') + field('پورت', '<input class="form-control" id="s_port" type="number" value="' + (s.publicPort || '') + '" placeholder="خودکار">') + field('امنیت', '<select class="form-control" id="s_sec">' + opts([['auto', 'خودکار'], ['none', 'بدون TLS'], ['tls', 'TLS']], s.security) + '</select>') + field('Fingerprint', '<input class="form-control code-input" id="s_fp" value="' + esc(s.fp) + '">') + field('ALPN', '<input class="form-control code-input" id="s_alpn" value="' + esc(s.alpn) + '">') +
      '<button class="btn btn-primary" onclick="PPX_UI.saveSettings()" style="width:100%">' + ic('check') + ' ذخیره تنظیمات</button></div></div>' +
      '<div class="card" style="margin-top:14px"><div class="card-title">' + ic('download') + 'پشتیبان‌گیری و بازیابی</div><div class="card-desc">شامل اینباندها، کاربران، ترافیک و تنظیمات اشتراک.</div><div class="toolbar"><button class="btn btn-secondary" onclick="PPX_UI.backup()">' + ic('download') + ' دانلود پشتیبان</button><label class="btn btn-secondary" style="cursor:pointer">' + ic('up') + ' بازیابی از فایل<input type="file" accept=".json" hidden onchange="PPX_UI.restore(this)"></label><button class="btn btn-danger" onclick="PPX_UI.reseed()">بازگشت به اینباندهای پیش‌فرض</button></div></div>';
  }

  function renderAll() { renderOverview(); renderInbounds(); renderClients(); renderSubset(); var a = $('#nav-clients .nav-tag'); if (a) a.textContent = fa(S.clients.length); var b = $('#nav-inbounds .nav-tag'); if (b) b.textContent = fa(S.inbounds.length); }

  /* ---------- theme ---------- */
  function applyTheme(t) { var r = document.documentElement; r.classList.toggle('dark', t !== 'light'); r.classList.toggle('ultra', t === 'ultra'); r.setAttribute('data-theme', t === 'light' ? 'light' : 'dark'); try { localStorage.setItem('ppx-theme', t); } catch (e) { } var b = $('#ppxThemeBtn'); if (b) b.innerHTML = t === 'light' ? ic('moon') : ic('sun'); }
  function initTheme() { var t = 'light'; try { t = localStorage.getItem('ppx-theme') || (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light'); } catch (e) { } applyTheme(t); var b = $('#ppxThemeBtn'); if (b) b.onclick = function () { var c = localStorage.getItem('ppx-theme') || 'light'; applyTheme(c === 'light' ? 'dark' : c === 'dark' ? 'ultra' : 'light'); }; }

  /* ---------- public API ---------- */
  window.PPX_UI = {
    sel: function () { return S.sel; }, setQ: function (v) { S.q = v; renderClients(); var i = $('#tab-clients .toolbar input.grow'); if (i) { i.focus(); i.setSelectionRange(v.length, v.length); } }, setIq: function (v) { S.iq = v; renderInbounds(); var i = $('#tab-inbounds .toolbar input.grow'); if (i) { i.focus(); i.setSelectionRange(v.length, v.length); } }, setCf: function (v) { S.cf = v; renderClients(); },
    pick: function (id, on) { on ? S.sel.add(id) : S.sel.delete(id); renderClients(); }, pickAll: function (on) { S.clients.forEach(function (c) { on ? S.sel.add(c.id) : S.sel.delete(c.id); }); renderClients(); },
    editInbound: editInbound, editClient: editClient, bulk: bulk, attach: attach, showClient: showClient,
    toggleInbound: async function (id) { await api('inbounds/toggle', { id: id }); refresh(); }, toggleClient: async function (id) { await api('clients/toggle', { id: id }); refresh(); },
    cloneInbound: async function (id) { await api('inbounds/clone', { id: id }); toast('کپی شد'); refresh(); },
    resetInbound: function (id) { confirmBox(id ? 'ترافیک این اینباند صفر شود؟' : 'ترافیک همه‌ی اینباندها صفر شود؟', async function () { await api('inbounds/resetTraffic', id ? { id: id } : { all: true }); refresh(); }); },
    delInbound: function (id) { confirmBox('این اینباند حذف شود؟ کانفیگ مربوطه از اشتراک کاربران حذف می‌شود.', async function () { await api('inbounds/delete', { id: id }); refresh(); }); },
    resetClient: function (id) { confirmBox('ترافیک این کاربر صفر شود؟', async function () { await api('clients/resetTraffic', { ids: [id] }); refresh(); }); },
    resetSel: function () { confirmBox('ترافیک کاربران انتخاب‌شده صفر شود؟', async function () { await api('clients/resetTraffic', { ids: [...S.sel] }); refresh(); }); },
    delClients: function (ids) { confirmBox(fa(ids.length) + ' کاربر حذف شود؟', async function () { await api('clients/delete', { ids: ids }); S.sel.clear(); refresh(); }); },
    qr: function (cid, i) { var c = S.clients.find(function (x) { return x.id === cid; }); var l = c.links[i]; modal(esc(l.remark), '<div class="hero-qr" style="width:260px;height:260px;margin:0 auto">' + ppQr.svg(l.link) + '</div><p class="ppx-hint ltr" style="word-break:break-all;margin-top:10px">' + esc(l.link) + '</p>', '<button class="btn btn-primary" onclick="PPX_UI.cpText(' + "'" + l.link.replace(/'/g, "\\'") + "'" + ')">' + ic('copy') + ' کپی</button>'); },
    cpAll: function (cid) { var c = S.clients.find(function (x) { return x.id === cid; }); copy(c.links.map(function (l) { return l.link; }).join('\n')); },
    cp: function (cid, i) { copy(S.clients.find(function (x) { return x.id === cid; }).links[i].link); }, cpText: copy,
    saveSettings: async function () { var g = function (k) { return $('#s_' + k); }; await api('settings/save', { title: g('title').value, announce: g('announce').value, supportUrl: g('support').value, updateHours: +g('hours').value, infoConfig: g('info').checked, announceConfig: g('ann').checked, remarkInfo: g('rem').checked, showApps: g('apps').checked, publicHost: g('host').value, publicPort: +g('port').value || 0, security: g('sec').value, fp: g('fp').value, alpn: g('alpn').value }); toast('ذخیره شد'); refresh(); },
    backup: function () { location.href = '/panel/api/backup'; },
    restore: function (inp) { var f = inp.files[0]; if (!f) return; var r = new FileReader(); r.onload = function () { try { var d = JSON.parse(r.result); confirmBox('همه‌ی داده‌ی فعلی با فایل پشتیبان جایگزین شود؟', async function () { await api('restore', { db: d }); toast('بازیابی شد'); refresh(); }); } catch (e) { toast('فایل نامعتبر'); } }; r.readAsText(f); },
    reseed: function () { confirmBox('همه‌ی اینباندها و کاربران حذف و پیش‌فرض‌ها ساخته می‌شود. ادامه می‌دهید؟', async function () { await api('seed', {}); refresh(); }); },
    onTab: function (t) { if (['overview', 'inbounds', 'clients', 'subset'].indexOf(t) >= 0) refresh(); }
  };

  document.addEventListener('DOMContentLoaded', function () {
    initTheme(); refresh().catch(function () { });
    setInterval(async function () { if (document.hidden) return; var t = active(); if (t === 'overview' || t === 'clients' || t === 'inbounds') { try { var j = await api('state'); S.settings = j.settings; S.inbounds = j.inbounds; S.clients = j.clients; S.status = j.status; if (t === 'overview') renderOverview(); else if (!document.querySelector('.ppx-modal') && !(document.activeElement && document.activeElement.tagName === 'INPUT')) { t === 'clients' ? renderClients() : renderInbounds(); } } catch (e) { } } }, 4000);
  });
})();
