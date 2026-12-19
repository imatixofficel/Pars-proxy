// Compact QR Code generator (byte mode, ECC level M) - based on the public QR spec.
(function (root) {
  var ECC_M = { cw: [10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
    blocks: [1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49] };
  function rawModules(v) {
    var r = (16 * v + 128) * v + 64;
    if (v >= 2) { var n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) r -= 36; }
    return r;
  }
  function dataCodewords(v) { return Math.floor(rawModules(v) / 8) - ECC_M.cw[v - 1] * ECC_M.blocks[v - 1]; }
  var EXP = new Array(512), LOG = new Array(256);
  (function () { var x = 1; for (var i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; } for (i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  function gmul(a, b) { return a && b ? EXP[LOG[a] + LOG[b]] : 0; }
  function rsGen(deg) { var p = [1]; for (var i = 0; i < deg; i++) { var q = new Array(p.length + 1).fill(0); for (var j = 0; j < p.length; j++) { q[j] ^= p[j]; q[j + 1] ^= gmul(p[j], EXP[i]); } p = q; } return p; }
  function rsRem(data, deg) { var g = rsGen(deg), r = new Array(deg).fill(0); data.forEach(function (b) { var f = b ^ r.shift(); r.push(0); for (var i = 0; i < deg; i++) r[i] ^= gmul(g[i + 1], f); }); return r; }
  function utf8(s) { return Array.from(new TextEncoder().encode(s)); }
  function make(text) {
    var bytes = utf8(text), v, i;
    for (v = 1; v <= 40; v++) { var cc = v < 10 ? 8 : 16; if (4 + cc + bytes.length * 8 <= dataCodewords(v) * 8) break; }
    if (v > 40) throw new Error('too long');
    var bits = []; function put(val, n) { for (var k = n - 1; k >= 0; k--) bits.push((val >>> k) & 1); }
    put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(function (b) { put(b, 8); });
    var cap = dataCodewords(v) * 8; put(0, Math.min(4, cap - bits.length)); while (bits.length % 8) bits.push(0);
    for (var pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) put(pad, 8);
    var data = []; for (i = 0; i < bits.length; i += 8) { var b = 0; for (var k = 0; k < 8; k++) b = (b << 1) | bits[i + k]; data.push(b); }
    var nb = ECC_M.blocks[v - 1], eccLen = ECC_M.cw[v - 1], raw = Math.floor(rawModules(v) / 8), short = nb - raw % nb, sl = Math.floor(raw / nb) - eccLen, blocks = [], pos = 0;
    for (i = 0; i < nb; i++) { var dl = sl + (i < short ? 0 : 1), d = data.slice(pos, pos + dl); pos += dl; blocks.push({ d: d, e: rsRem(d, eccLen) }); }
    var out = []; for (i = 0; i < sl + 1; i++) blocks.forEach(function (bl) { if (i < bl.d.length) out.push(bl.d[i]); });
    for (i = 0; i < eccLen; i++) blocks.forEach(function (bl) { out.push(bl.e[i]); });
    var size = v * 4 + 17, M = [], F = [];
    for (i = 0; i < size; i++) { M.push(new Array(size).fill(false)); F.push(new Array(size).fill(false)); }
    function set(x, y, d) { M[y][x] = d; F[y][x] = true; }
    function finder(cx, cy) { for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) { var x = cx + dx, y = cy + dy; if (x < 0 || y < 0 || x >= size || y >= size) continue; var d = Math.max(Math.abs(dx), Math.abs(dy)); set(x, y, d !== 2 && d !== 4); } }
    finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
    for (i = 0; i < size; i++) { if (!F[6][i]) set(i, 6, i % 2 === 0); if (!F[i][6]) set(6, i, i % 2 === 0); }
    var n = v === 1 ? 0 : Math.floor(v / 7) + 2, ap = [];
    if (n) { var step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (n * 2 - 2)) * 2; ap.push(6); for (i = n - 1; i >= 1; i--) ap.splice(1, 0, 0); ap = [6]; for (var p = size - 7; ap.length < n; p -= step) ap.splice(1, 0, p); }
    ap.forEach(function (ax, a) { ap.forEach(function (ay, b) { if ((a === 0 && b === 0) || (a === 0 && b === n - 1) || (a === n - 1 && b === 0)) return; for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1); }); });
    function fmt(mask) { var d = (0 << 3) | mask; /* ECC M = 0b00 */ var r = d; for (var k = 0; k < 10; k++) r = (r << 1) ^ ((r >>> 9) * 0x537); var f = ((d << 10) | r) ^ 0x5412; function bit(k) { return ((f >>> k) & 1) !== 0; }
      for (var k = 0; k <= 5; k++) set(8, k, bit(k)); set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8)); for (k = 9; k < 15; k++) set(14 - k, 8, bit(k));
      for (k = 0; k < 8; k++) set(size - 1 - k, 8, bit(k)); for (k = 8; k < 15; k++) set(8, size - 15 + k, bit(k)); set(8, size - 8, true); }
    fmt(0);
    if (v >= 7) { var rem = v; for (i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25); var vb = (v << 12) | rem; for (i = 0; i < 18; i++) { var bt = ((vb >>> i) & 1) !== 0, a2 = size - 11 + i % 3, b2 = Math.floor(i / 3); set(a2, b2, bt); set(b2, a2, bt); } }
    var idx = 0, up = true; for (var right = size - 1; right >= 1; right -= 2) { if (right === 6) right = 5; for (var vert = 0; vert < size; vert++) for (var j = 0; j < 2; j++) { var x = right - j, y = (right + 1) & 2 ? vert : size - 1 - vert; y = up ? size - 1 - vert : vert; if (!F[y][x] && idx < out.length * 8) { M[y][x] = ((out[idx >>> 3] >>> (7 - (idx & 7))) & 1) !== 0; idx++; } } up = !up; }
    var masks = [function (x, y) { return (x + y) % 2 === 0; }, function (x, y) { return y % 2 === 0; }, function (x) { return x % 3 === 0; }, function (x, y) { return (x + y) % 3 === 0; }, function (x, y) { return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; }, function (x, y) { return x * y % 2 + x * y % 3 === 0; }, function (x, y) { return (x * y % 2 + x * y % 3) % 2 === 0; }, function (x, y) { return ((x + y) % 2 + x * y % 3) % 2 === 0; }];
    function penalty(G) { var s = 0, x, y, run, c; for (y = 0; y < size; y++) { run = 1; for (x = 1; x < size; x++) { if (G[y][x] === G[y][x - 1]) { run++; if (run === 5) s += 3; else if (run > 5) s++; } else run = 1; } }
      for (x = 0; x < size; x++) { run = 1; for (y = 1; y < size; y++) { if (G[y][x] === G[y - 1][x]) { run++; if (run === 5) s += 3; else if (run > 5) s++; } else run = 1; } }
      for (y = 0; y < size - 1; y++) for (x = 0; x < size - 1; x++) if (G[y][x] === G[y][x + 1] && G[y][x] === G[y + 1][x] && G[y][x] === G[y + 1][x + 1]) s += 3;
      var pat = [true, false, true, true, true, false, true, false, false, false, false], pr = pat.slice().reverse();
      function chk(arr) { var c = 0; for (var i = 0; i + 11 <= arr.length; i++) { var a = true, b = true; for (var k = 0; k < 11; k++) { if (arr[i + k] !== pat[k]) a = false; if (arr[i + k] !== pr[k]) b = false; } if (a || b) c++; } return c; }
      for (y = 0; y < size; y++) s += 40 * chk(G[y]); for (x = 0; x < size; x++) { var col = []; for (y = 0; y < size; y++) col.push(G[y][x]); s += 40 * chk(col); }
      var dark = 0; G.forEach(function (r) { r.forEach(function (b) { if (b) dark++; }); }); s += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10; return s; }
    var best = null, bestScore = 1e9, bestMask = 0;
    for (var m = 0; m < 8; m++) { var G = M.map(function (r, y) { return r.map(function (b, x) { return F[y][x] ? b : (b !== masks[m](x, y)); }); }); var sc = penalty(G); if (sc < bestScore) { bestScore = sc; best = G; bestMask = m; } }
    M = best; fmt(bestMask);
    return M;
  }
  function svg(text, opts) {
    opts = opts || {}; var q = make(text), n = q.length, b = opts.border == null ? 2 : opts.border, d = '';
    q.forEach(function (row, y) { row.forEach(function (on, x) { if (on) d += 'M' + (x + b) + ',' + (y + b) + 'h1v1h-1z'; }); });
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + (n + 2 * b) + ' ' + (n + 2 * b) + '" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="' + (opts.bg || '#fff') + '"/><path d="' + d + '" fill="' + (opts.fg || '#000') + '"/></svg>';
  }
  root.ppQr = { make: make, svg: svg };
})(typeof window !== 'undefined' ? window : globalThis);
