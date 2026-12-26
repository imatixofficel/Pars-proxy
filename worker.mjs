// lib/dns-wire.mjs
var TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };
function dnsQuestion(name, type = "A") {
  const code = TYPES[String(type).toUpperCase()] || Number(type);
  const labels = name.replace(/\.$/, "").split(".");
  if (!Number.isInteger(code) || code < 1 || code > 65535 || name.length > 254 || labels.some((l) => !l.length || l.length > 63 || !/^[a-zA-Z0-9_-]+$/.test(l))) throw new RangeError("Invalid DNS name or record type");
  const id = crypto.getRandomValues(new Uint8Array(2));
  return new Uint8Array([...id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...labels.flatMap((l) => [l.length, ...new TextEncoder().encode(l)]), 0, code >> 8, code & 255, 0, 1]);
}
function dnsJson(bytes, question) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const requireBytes = (offset, size) => {
    if (offset < 0 || offset + size > bytes.length) throw new Error("Truncated DNS response");
  };
  requireBytes(0, 12);
  if (!(bytes[2] & 128) || bytes[0] !== question[0] || bytes[1] !== question[1]) throw new Error("Invalid DNS response ID or flags");
  function nameAt(offset) {
    const labels = [], seen = /* @__PURE__ */ new Set();
    let next;
    while (true) {
      requireBytes(offset, 1);
      if (seen.has(offset) || seen.size > 128) throw new Error("Invalid DNS compression");
      seen.add(offset);
      const length = bytes[offset++];
      if (!length) return { name: labels.join(".") + ".", next: next ?? offset };
      if ((length & 192) === 192) {
        requireBytes(offset, 1);
        next ??= offset + 1;
        offset = (length & 63) << 8 | bytes[offset];
        continue;
      }
      if (length > 63) throw new Error("Invalid DNS label");
      requireBytes(offset, length);
      labels.push(new TextDecoder().decode(bytes.subarray(offset, offset + length)));
      offset += length;
    }
  }
  let cursor = 12;
  const questions = [], answers = [];
  for (let i = 0; i < view.getUint16(4); i++) {
    const q = nameAt(cursor);
    cursor = q.next;
    requireBytes(cursor, 4);
    questions.push({ name: q.name, type: view.getUint16(cursor) });
    cursor += 4;
  }
  for (let i = 0; i < view.getUint16(6); i++) {
    const name = nameAt(cursor);
    cursor = name.next;
    requireBytes(cursor, 10);
    const type = view.getUint16(cursor), TTL = view.getUint32(cursor + 4), size = view.getUint16(cursor + 8);
    cursor += 10;
    requireBytes(cursor, size);
    const dataBytes = bytes.subarray(cursor, cursor + size);
    let data;
    if (type === 1 && size === 4) data = [...dataBytes].join(".");
    else if (type === 28 && size === 16) data = Array.from({ length: 8 }, (_, n) => view.getUint16(cursor + n * 2).toString(16)).join(":");
    else if ([2, 5, 12].includes(type)) data = nameAt(cursor).name;
    else if (type === 15 && size >= 3) data = `${view.getUint16(cursor)} ${nameAt(cursor + 2).name}`;
    else if (type === 16) {
      const text = [];
      for (let n = 0; n < size; ) {
        const length = dataBytes[n++];
        if (n + length > size) throw new Error("Truncated TXT record");
        text.push(JSON.stringify(new TextDecoder().decode(dataBytes.subarray(n, n + length))));
        n += length;
      }
      data = text.join(" ");
    } else data = [...dataBytes].map((n) => n.toString(16).padStart(2, "0")).join("");
    answers.push({ name: name.name, type, TTL, data });
    cursor += size;
  }
  return { Status: bytes[3] & 15, TC: !!(bytes[2] & 2), RD: !!(bytes[2] & 1), RA: !!(bytes[3] & 128), AD: !!(bytes[3] & 32), CD: !!(bytes[3] & 16), Question: questions, Answer: answers };
}
async function queryDnsJson(url, name, type, fetchImpl = fetch) {
  const question = dnsQuestion(name, type);
  const response = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/dns-message", Accept: "application/dns-message" }, body: question, signal: AbortSignal.timeout(1e4) });
  if (!response.ok) throw new Error(`DNS upstream HTTP ${response.status}`);
  return dnsJson(new Uint8Array(await response.arrayBuffer()), question);
}

// lib/client-dns.mjs
var DNS_DEFAULTS = Object.freeze({ mode: "real", resolver: "panel", route: "direct", bootstrap: "1.1.1.1", ipv6: false, tun: false, blockQuic: false, exclusions: "localhost\nlan\nlocal", domains: "", domainResolver: "https://1.1.1.1/dns-query", forceProxy: "", gatewayFallbacks: "" });
var domainList = (value) => [...new Set(String(value).split(/[\s,]+/).filter(Boolean).map((v) => v.toLowerCase().replace(/^\*?\./, "")))];
var isIP = (value) => /^(\d{1,3}\.){3}\d{1,3}$/.test(value) ? value.split(".").every((n) => +n <= 255) : value.includes(":") && (() => {
  try {
    return !!new URL(`http://[${value}]/`).hostname;
  } catch {
    return false;
  }
})();
function parseResolver(value) {
  if (value === "panel") return { type: "panel" };
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("DNS resolver must use https://, tls://, tcp://, udp://, quic:// or h3://.");
  }
  const type = { "https:": "https", "tls:": "tls", "tcp:": "tcp", "udp:": "udp", "quic:": "quic", "h3:": "h3" }[url.protocol];
  if (!type || !url.hostname || url.username || url.password || url.hash || url.port && (+url.port < 1 || +url.port > 65535)) throw new Error("Invalid DNS resolver URL. Credentials and fragments are not supported.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (!isIP(host) && (host.length > 253 || !host.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) throw new Error("Invalid DNS resolver hostname.");
  if (!["https", "h3"].includes(type) && (url.pathname && url.pathname !== "/" || url.search)) throw new Error("Only HTTPS/HTTP3 DNS supports a path or query.");
  return { type, server: url.hostname.replace(/^\[|\]$/g, ""), server_port: +(url.port || { https: 443, h3: 443, tls: 853, quic: 853, tcp: 53, udp: 53 }[type]), ...["https", "h3"].includes(type) ? { path: (url.pathname === "/" ? "/dns-query" : url.pathname || "/dns-query") + url.search } : {} };
}
function normalizeDns(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid client DNS settings.");
  const p = Object.fromEntries(Object.entries(DNS_DEFAULTS).map(([k, v]) => [k, input[k] ?? v]));
  for (const k of ["ipv6", "tun", "blockQuic"]) if (typeof p[k] !== "boolean") throw new Error(`Invalid DNS ${k} toggle.`);
  if (!["real", "fake-ip"].includes(p.mode) || !["direct", "proxy"].includes(p.route)) throw new Error("Invalid DNS mode or route.");
  for (const k of ["resolver", "bootstrap", "domainResolver"]) {
    if (typeof p[k] !== "string" || p[k].length > 2048) throw new Error(`Invalid DNS ${k}.`);
    p[k] = p[k].trim();
  }
  if (!isIP(p.bootstrap)) throw new Error("Bootstrap DNS must be an IPv4 or IPv6 address.");
  for (const k of ["exclusions", "domains", "forceProxy"]) {
    if (typeof p[k] !== "string" || p[k].length > 8192) throw new Error(`Invalid DNS ${k} list.`);
    const list = domainList(p[k]);
    if (list.length > 100 || list.some((d) => d.length > 253 || !d.split(".").every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)))) throw new Error("Enter domain suffixes only, one per line (no URLs or paths).");
    p[k] = list.join("\n");
  }
  for (const k of ["resolver", "domainResolver"]) {
    const r = parseResolver(p[k]);
    if (p.route === "proxy" && (k === "resolver" || p.domains) && r.type === "panel") throw new Error("For proxy-routed DNS, enter an external HTTPS/TLS/TCP resolver instead of panel to avoid connecting the Worker back to itself.");
    if (p.route === "proxy" && (k === "resolver" || p.domains) && ["udp", "quic", "h3"].includes(r.type)) throw new Error("Worker tunnels carry TCP. Use HTTPS, TLS or TCP DNS for proxy-routed DNS; UDP/QUIC/HTTP3 require direct DNS.");
  }
  if (typeof p.gatewayFallbacks !== "string" || p.gatewayFallbacks.length > 4096) throw new Error("Invalid gateway fallback list.");
  const fallback = [...new Set(p.gatewayFallbacks.split(/\s+/).filter(Boolean))];
  if (fallback.length > 3) throw new Error("Use at most three gateway fallback resolvers.");
  fallback.forEach(validateDoh);
  p.gatewayFallbacks = fallback.join("\n");
  return p;
}
function validateDoh(value) {
  if (value && parseResolver(value).type !== "https") throw new Error("The panel DNS gateway requires an HTTPS DoH URL. Configure other transports under Client DNS.");
  return value;
}
function readDns(stored) {
  return normalizeDns(stored ? JSON.parse(stored) : {});
}
function dnsFromForm(form) {
  const p = {};
  for (const [k, v] of Object.entries(DNS_DEFAULTS)) p[k] = typeof v === "boolean" ? form.get(`clientDns_${k}`) === "on" : String(form.get(`clientDns_${k}`) ?? v);
  return normalizeDns(p);
}
function server(value, tag2, p, host) {
  let r = parseResolver(value);
  if (r.type === "panel") r = { type: "https", server: host, path: "/dns-query" };
  return { ...r, tag: tag2, ...!isIP(r.server) ? { domain_resolver: "bootstrap-dns" } : {}, ...p.route === "proxy" ? { detour: "select" } : {} };
}
function singboxDns(p, host) {
  const servers = [{ type: "udp", tag: "bootstrap-dns", server: p.bootstrap }, server(p.resolver, "remote-dns", p, host)];
  const rules = [];
  if (p.domains) {
    servers.push(server(p.domainResolver, "domain-dns", p, host));
    rules.push({ domain_suffix: domainList(p.domains), action: "route", server: "domain-dns" });
  }
  if (p.mode === "fake-ip") {
    servers.push({ type: "fakeip", tag: "fake-dns", inet4_range: "198.18.0.0/15", ...p.ipv6 ? { inet6_range: "fc00::/18" } : {} });
    if (p.exclusions) rules.push({ domain_suffix: domainList(p.exclusions), action: "route", server: "remote-dns" });
    rules.push({ query_type: p.ipv6 ? ["A", "AAAA"] : ["A"], action: "route", server: "fake-dns" });
  }
  return { servers, rules, final: "remote-dns", strategy: p.ipv6 ? "prefer_ipv4" : "ipv4_only" };
}
function singboxDnsExtras(config2, p) {
  if (p.tun) config2.inbounds.push({ type: "tun", tag: "tun-in", address: ["172.19.0.1/30", ...p.ipv6 ? ["fdfe:dcba:9876::1/126"] : []], auto_route: true, strict_route: true, stack: "mixed" });
  const extra = [];
  if (p.blockQuic) extra.push({ network: "udp", port: 443, action: "reject" });
  if (p.forceProxy) extra.push({ domain_suffix: domainList(p.forceProxy), outbound: "select" });
  config2.route.rules.splice(2, 0, ...extra);
}
function clashDns(p, host) {
  const endpoint = (v) => v === "panel" ? `https://${host}/dns-query` : v.replace(/^h3:\/\//, "https://") + (v.startsWith("h3://") ? "#h3=true" : "");
  const d = { enable: true, listen: "127.0.0.1:1053", ipv6: p.ipv6, "enhanced-mode": p.mode === "fake-ip" ? "fake-ip" : "redir-host", "default-nameserver": [p.bootstrap], "proxy-server-nameserver": [p.bootstrap], nameserver: [endpoint(p.resolver) + (p.route === "proxy" ? "#PROXY" : "")] };
  if (p.mode === "fake-ip") {
    d["fake-ip-range"] = "198.18.0.1/16";
    if (p.ipv6) d["fake-ip-range6"] = "fc00::/18";
    d["fake-ip-filter"] = domainList(p.exclusions + "\n" + p.domains).flatMap((d2) => [d2, `+.${d2}`]);
  }
  if (p.domains) d["nameserver-policy"] = Object.fromEntries(domainList(p.domains).map((d2) => [`+.${d2}`, endpoint(p.domainResolver) + (p.route === "proxy" ? "#PROXY" : "")]));
  return `dns: ${JSON.stringify(d)}
${p.tun ? "tun: " + JSON.stringify({ enable: true, stack: "mixed", "auto-route": true, "strict-route": true, "auto-detect-interface": true, "dns-hijack": ["any:53", "tcp://any:53"] }) + "\n" : ""}`;
}
function clashDnsRules(p) {
  return (p.blockQuic ? "\n  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" : "") + domainList(p.forceProxy).map((d) => `
  - DOMAIN-SUFFIX,${d},PROXY`).join("");
}
var html = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
function dnsControls(p) {
  const select = (k, label, options) => `<div class="form-group"><label class="form-label" for="clientDns_${k}">${label}</label><select class="form-control" id="clientDns_${k}" name="clientDns_${k}">${options.map(([v, t]) => `<option value="${v}" ${p[k] === v ? "selected" : ""}>${t}</option>`).join("")}</select></div>`;
  const field = (k, label, hint, area = false) => `<div class="form-group"><label class="form-label" for="clientDns_${k}">${label}</label>${area ? `<textarea rows="3"` : '<input type="text"'} class="form-control code-input" id="clientDns_${k}" name="clientDns_${k}" ${area ? `>${html(p[k])}</textarea>` : `value="${html(p[k])}" />`}<p class="card-desc">${hint}</p></div>`;
  return `<div class="card" style="margin-bottom:20px"><div class="card-title">Client DNS &amp; site routing</div><p class="card-desc">Applies to full Mihomo/Clash, Sing-box and Xray JSON subscriptions. Individual VLESS/Trojan/SS links cannot carry these settings; native-only profiles use their own DNS settings. Fake IP needs TUN or client DNS interception. It preserves domain names for routing, but does not change the country or reputation of your exit IP.</p><p class="card-desc">Xray exposes DNS at 127.0.0.1:1053. Enable VPN/TUN in your Xray client app. For h3 resolver URLs, Xray uses HTTPS over TCP at the same endpoint, which must support ordinary DoH. QUIC DNS connects directly; TLS DNS uses a verified TLS connection.</p><form action="/panel/settings/protocols" method="POST"><input type="hidden" name="clientDnsSettings" value="1" />
  ${select("mode", "DNS answer mode", [["real", "Real IP"], ["fake-ip", "Fake IP (Fake DNS)"]])}
  ${field("resolver", "Client DNS resolver", "Use panel, https://1.1.1.1/dns-query, tls://1.1.1.1, tcp://1.1.1.1, udp://1.1.1.1, quic://dns.adguard-dns.com or h3://dns.google/dns-query. The resolver must support the selected transport.")}
  ${select("route", "DNS connection route", [["direct", "Direct from device"], ["proxy", "Through selected proxy (HTTPS / TLS / TCP)"]])}
  ${field("bootstrap", "Bootstrap DNS IP", "Resolves proxy and resolver hostnames directly to avoid DNS loops. Use an address reachable from your device.")}
  ${["ipv6", "tun", "blockQuic"].map((k, i) => `<label style="display:block;margin:12px 0"><input type="checkbox" name="clientDns_${k}" ${p[k] ? "checked" : ""} /> ${["Enable IPv6 DNS answers", "Enable TUN for Mihomo/Sing-box (requires client VPN/admin permission)", "Reject UDP port 443 to encourage HTTPS over TCP"][i]}</label>`).join("")}
  ${field("exclusions", "Fake IP exclusions", "Domain suffixes, one per line. These receive real addresses.", true)}
  ${field("domains", "Domains using a separate resolver", "Domain suffixes, one per line. Overrides Fake IP for these domains. Useful with a trusted Smart DNS service; access depends on that service.", true)}
  ${field("domainResolver", "Resolver for those domains", "Same URL formats as the main resolver. Uses the DNS connection route selected above.")}
  ${field("forceProxy", "Always send these domains through the selected proxy", "Domain suffixes, one per line, applied before country bypass rules. For Google services you can include google.com, googleapis.com and gstatic.com. Choose a working proxy in your client; selecting DIRECT still connects directly.", true)}
  ${field("gatewayFallbacks", "Panel gateway fallback resolvers", "Optional HTTPS DoH URLs, one per line (maximum three). The panel retries these in order if its primary upstream times out, fails to connect or returns an HTTP error. Queries may be sent to these providers. Applies to /dns-query and /dns-json.", true)}
  <p class="card-desc">For IP-based regional blocks, configure a tested external exit under Routing &amp; Chain. The panel gateway below accepts HTTPS DoH upstreams; other DNS transports run in your client. Browser-specific Secure DNS may bypass client DNS policies.</p><button class="btn btn-primary" type="submit">Save client DNS &amp; routing</button></form></div>`;
}

// lib/dns-fallback.mjs
async function fetchDnsWithFallback(primary, fallbacks, init, fetchImpl = fetch, dnsParam) {
  const urls = [.../* @__PURE__ */ new Set([primary, ...fallbacks.split(/\s+/).filter(Boolean)])];
  let lastError;
  for (const endpoint of urls) {
    try {
      const url = new URL(endpoint);
      if (dnsParam !== void 0) url.searchParams.set("dns", dnsParam);
      const response = await fetchImpl(url.toString(), { ...init, signal: AbortSignal.timeout(5e3) });
      if (response.ok) return response;
      await response.body?.cancel();
      lastError = new Error(`DNS upstream HTTP ${response.status}`);
    } catch (error3) {
      lastError = error3;
    }
  }
  throw lastError || new Error("No DNS upstream available");
}

// lib/xray-dns.mjs
var domains = (text) => text.split("\n").filter(Boolean).map((d) => `domain:${d}`);
var literal = (host) => host.includes(":") || /^(\d+\.){3}\d+$/.test(host);
var authority = (host) => host.includes(":") ? `[${host}]` : host;
function applyXrayDns(config2, policy, panelHost) {
  const proxies = config2.outbounds.filter((o) => ["vless", "trojan", "shadowsocks"].includes(o.protocol));
  if (!proxies.length) throw new Error("Xray export requires a proxy outbound.");
  const proxyTag = proxies[0].tag;
  const bootstrapHosts = /* @__PURE__ */ new Set();
  const addHost = (host) => {
    if (host && !literal(host)) bootstrapHosts.add(`full:${host}`);
  };
  for (const outbound of proxies) {
    for (const remote of outbound.settings.vnext || outbound.settings.servers || []) addHost(remote.address);
    outbound.streamSettings.sockopt = { ...outbound.streamSettings.sockopt, domainStrategy: policy.ipv6 ? "UseIP" : "UseIPv4" };
  }
  const routeRules = [{ type: "field", inboundTag: ["dns-bootstrap"], outboundTag: "dns-bootstrap-out" }];
  config2.outbounds.push(
    { tag: "dns-bootstrap-out", protocol: "freedom", settings: {} },
    { tag: "dns-direct-out", protocol: "freedom", settings: {}, streamSettings: { sockopt: { domainStrategy: policy.ipv6 ? "UseIP" : "UseIPv4" } } },
    { tag: "dns-out", protocol: "dns", settings: { nonIPQuery: "reject" } }
  );
  function resolver(value, tag2) {
    const r = parseResolver(value === "panel" ? `https://${panelHost}/dns-query` : value);
    addHost(r.server);
    const hostPort = `${authority(r.server)}:${r.server_port}`;
    let address;
    let outboundTag = policy.route === "proxy" ? proxyTag : "dns-direct-out";
    if (r.type === "udp") address = r.server;
    else if (r.type === "quic") address = `quic+local://${hostPort}`;
    else if (r.type === "https" || r.type === "h3") address = `https://${hostPort}${r.path}`;
    else address = `tcp://${hostPort}`;
    if (r.type === "tls") {
      outboundTag = `${tag2}-tls-out`;
      config2.outbounds.push({
        tag: outboundTag,
        protocol: "freedom",
        settings: {},
        streamSettings: {
          network: "tcp",
          security: "tls",
          tlsSettings: { serverName: r.server, allowInsecure: false },
          sockopt: { domainStrategy: policy.ipv6 ? "UseIP" : "UseIPv4", ...policy.route === "proxy" ? { dialerProxy: proxyTag } : {} }
        }
      });
    }
    routeRules.push({ type: "field", inboundTag: [tag2], outboundTag });
    return { address, ...r.type === "udp" ? { port: r.server_port } : {}, tag: tag2 };
  }
  const primary = resolver(policy.resolver, "dns-primary");
  const servers = [];
  if (policy.domains) servers.push({ ...resolver(policy.domainResolver, "dns-domain"), domains: domains(policy.domains), skipFallback: true, finalQuery: true });
  if (policy.mode === "fake-ip") {
    if (policy.exclusions) servers.push({ ...primary, domains: domains(policy.exclusions), skipFallback: true, finalQuery: true });
    servers.push({ address: "fakedns" });
    config2.fakedns = [{ ipPool: "198.18.0.0/15", poolSize: 65535 }, ...policy.ipv6 ? [{ ipPool: "fc00::/18", poolSize: 65535 }] : []];
  } else servers.push(primary);
  if (bootstrapHosts.size) servers.unshift({ address: policy.bootstrap, port: 53, tag: "dns-bootstrap", domains: [...bootstrapHosts], skipFallback: true, finalQuery: true });
  config2.dns = { servers, queryStrategy: policy.ipv6 ? "UseIP" : "UseIPv4", disableFallbackIfMatch: true, tag: "dns-primary" };
  const userInbounds = config2.inbounds.map((i) => i.tag);
  for (const inbound of config2.inbounds) {
    inbound.sniffing = policy.mode === "fake-ip" ? { enabled: true, destOverride: ["fakedns"], metadataOnly: true } : { enabled: true, destOverride: ["http", "tls"], routeOnly: true };
  }
  config2.inbounds.push({ tag: "dns-in", listen: "127.0.0.1", port: 1053, protocol: "dokodemo-door", settings: { address: policy.bootstrap, port: 53, network: "tcp,udp" } });
  routeRules.push(
    { type: "field", inboundTag: ["dns-in"], outboundTag: "dns-out" },
    { type: "field", inboundTag: userInbounds, port: "53", outboundTag: "dns-out" }
  );
  if (policy.blockQuic) routeRules.push({ type: "field", network: "udp", port: "443", outboundTag: "block" });
  if (policy.forceProxy) routeRules.push({ type: "field", domain: domains(policy.forceProxy), outboundTag: proxyTag });
  if (policy.mode === "fake-ip") routeRules.push({ type: "field", ip: ["198.18.0.0/15", ...policy.ipv6 ? ["fc00::/18"] : []], outboundTag: proxyTag });
  config2.routing.rules.unshift(...routeRules);
}

// lib/subscription-native.mjs
function mergeNativeSubscription(config2, raw) {
  if (!raw) return config2;
  const native = JSON.parse(raw);
  if (!native || !Array.isArray(native.outbounds)) throw new Error("Invalid NATIVE_CLIENT_CONFIG: expected outbounds");
  const entries = [...native.outbounds, ...native.endpoints || []];
  const tags = new Set(entries.map((entry) => entry.tag));
  if (tags.size !== entries.length || entries.some((entry) => !entry.tag || !entry.type)) throw new Error("Native entries need unique tags and types");
  const rename = (tag2) => {
    if (!tags.has(tag2)) throw new Error("Native configuration has an unresolved outbound reference");
    return `native-${tag2}`;
  };
  const copy = (entry) => ({
    ...entry,
    tag: rename(entry.tag),
    ...entry.detour ? { detour: rename(entry.detour) } : {},
    ...entry.outbounds ? { outbounds: entry.outbounds.map(rename) } : {},
    ...entry.default ? { default: rename(entry.default) } : {}
  });
  const selector = native.outbounds.find((entry) => entry.tag === native.route?.final && entry.type === "selector") || native.outbounds.find((entry) => entry.type === "selector");
  const selected = selector?.outbounds || entries.filter((entry) => !["direct", "block", "dns", "shadowtls", "selector", "urltest"].includes(entry.type)).map((entry) => entry.tag);
  config2.outbounds.push(...native.outbounds.map(copy));
  config2.endpoints.push(...(native.endpoints || []).map(copy));
  config2.outbounds.find((entry) => entry.tag === "select").outbounds.push(...selected.map(rename));
  return config2;
}

// lib/ss-websocket.mjs
import { Buffer } from "node:buffer";
import { createHash, hkdfSync, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
var SS_METHODS = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
var salts = /* @__PURE__ */ new Map();
function masterKey(password, length) {
  let previous = Buffer.alloc(0), key = Buffer.alloc(0);
  while (key.length < length) {
    previous = createHash("md5").update(Buffer.concat([previous, Buffer.from(password)])).digest();
    key = Buffer.concat([key, previous]);
  }
  return key.subarray(0, length);
}
function ssCipher(method, password, salt) {
  if (!SS_METHODS.includes(method)) throw new Error("Unsupported Shadowsocks cipher");
  const size = method === "aes-128-gcm" ? 16 : 32;
  const key = Buffer.from(hkdfSync("sha1", masterKey(password, size), salt, "ss-subkey", size));
  const nonce = Buffer.alloc(12);
  const algorithm = method === "chacha20-ietf-poly1305" ? "chacha20-poly1305" : method;
  const advance = () => {
    for (let i = 0; i < nonce.length; i++) {
      nonce[i] = nonce[i] + 1 & 255;
      if (nonce[i]) return;
    }
    throw new Error("Nonce exhausted");
  };
  return {
    encrypt(data) {
      const cipher = createCipheriv(algorithm, key, nonce, { authTagLength: 16 });
      const result = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
      advance();
      return result;
    },
    decrypt(data) {
      const cipher = createDecipheriv(algorithm, key, nonce, { authTagLength: 16 });
      cipher.setAuthTag(data.subarray(-16));
      const result = Buffer.concat([cipher.update(data.subarray(0, -16)), cipher.final()]);
      advance();
      return result;
    }
  };
}
function ssEncoder(method, password) {
  let salt = randomBytes(method === "aes-128-gcm" ? 16 : 32);
  const cipher = ssCipher(method, password, salt);
  return (data) => {
    const chunks = [salt];
    salt = Buffer.alloc(0);
    for (let offset = 0; offset < data.length; offset += 16383) {
      const part = data.subarray(offset, offset + 16383), length = Buffer.alloc(2);
      length.writeUInt16BE(part.length);
      chunks.push(cipher.encrypt(length), cipher.encrypt(part));
    }
    return Buffer.concat(chunks);
  };
}
function ssDecoder(method, password, onSalt = () => {
}) {
  let pending = Buffer.alloc(0), cipher, size, saltToCheck;
  const saltSize = method === "aes-128-gcm" ? 16 : 32;
  return (data) => {
    pending = Buffer.concat([pending, data]);
    const chunks = [];
    if (!cipher) {
      if (pending.length < saltSize) return chunks;
      const salt = pending.subarray(0, saltSize);
      saltToCheck = salt;
      cipher = ssCipher(method, password, salt);
      pending = pending.subarray(saltSize);
    }
    while (true) {
      if (size === void 0) {
        if (pending.length < 18) break;
        size = cipher.decrypt(pending.subarray(0, 18)).readUInt16BE();
        pending = pending.subarray(18);
        if (saltToCheck) {
          onSalt(saltToCheck);
          saltToCheck = null;
        }
        if (size > 16383) throw new Error("Invalid Shadowsocks chunk length");
      }
      if (pending.length < size + 16) break;
      chunks.push(cipher.decrypt(pending.subarray(0, size + 16)));
      pending = pending.subarray(size + 16);
      size = void 0;
    }
    return chunks;
  };
}
function serveShadowsocks(ws, settings, connect2, earlyData) {
  return new Promise((resolve) => {
    let socket, writer, closed = false, header = Buffer.alloc(0), queued = 0;
    const timer = setTimeout(() => close(), 1e4);
    const close = () => {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      try {
        Promise.resolve(socket?.close()).catch(() => {
        });
      } catch {
      }
      try {
        ws.close(1e3, "Closed");
      } catch {
      }
      resolve();
    };
    const encode2 = ssEncoder(settings.ssMethod, settings.ssPassword);
    const decode2 = ssDecoder(settings.ssMethod, settings.ssPassword, (salt) => {
      const now = Date.now();
      for (const [key2, expiry] of salts) if (expiry < now) salts.delete(key2);
      const key = createHash("sha256").update(settings.ssPassword).update(salt).digest("hex");
      if (salts.has(key) || salts.size >= 1e4) throw new Error("Replay or capacity limit");
      salts.set(key, now + 6e5);
    });
    async function process(data) {
      if (closed) return;
      for (const chunk of decode2(Buffer.from(data))) {
        if (!writer) {
          header = Buffer.concat([header, chunk]);
          if (!header.length) continue;
          const type = header[0];
          if (type === 3 && header.length < 2) continue;
          const length = type === 1 ? 4 : type === 4 ? 16 : type === 3 ? header[1] : -1;
          if (length < 1) throw new Error("Invalid destination");
          const start = type === 3 ? 2 : 1, end = start + length;
          if (header.length < end + 2) continue;
          const address = header.subarray(start, end);
          const host = type === 1 ? [...address].join(".") : type === 3 ? address.toString() : Array.from({ length: 8 }, (_, i) => address.readUInt16BE(i * 2).toString(16)).join(":");
          const port = header.readUInt16BE(end);
          if (!port) throw new Error("Invalid destination port");
          const payload = header.subarray(end + 2);
          header = Buffer.alloc(0);
          const open = async (viaRelay) => {
            if (socket) {
              try {
                writer?.releaseLock();
              } catch {
              }
              try {
                socket.close();
              } catch {
              }
            }
            try {
              socket = await connect2(host, port, viaRelay);
            } catch (error3) {
              if (!viaRelay && connect2.canRelay) return open(true);
              throw error3;
            }
            if (viaRelay || !connect2.canRelay) socket.closed?.catch(close);
            if (closed) {
              await socket.close();
              return;
            }
            clearTimeout(timer);
            writer = socket.writable.getWriter();
            void (async () => {
              const reader = socket.readable.getReader();
              let received = false;
              try {
                while (!closed) {
                  const { value, done } = await reader.read();
                  if (done) break;
                  received = true;
                  ws.send(encode2(value));
                }
              } catch (error3) {
                if (received || viaRelay || !connect2.canRelay) throw error3;
              } finally {
                reader.releaseLock();
              }
              if (!received && !viaRelay && connect2.canRelay && !closed) return open(true);
              close();
            })().catch(close);
            if (payload.length) await writer.write(payload);
          };
          await open(false);
        } else await writer.write(chunk);
      }
    }
    let queue = Promise.resolve();
    const receive = (data) => {
      const size = data.byteLength ?? data.size ?? data.length ?? 0;
      queued += size;
      if (queued > 1048576) {
        close();
        return;
      }
      queue = queue.then(async () => process(data instanceof Blob ? await data.arrayBuffer() : data)).catch((error3) => {
        console.warn("Shadowsocks session failed:", error3.message);
        close();
      }).finally(() => {
        queued -= size;
      });
    };
    ws.addEventListener("message", (event) => receive(event.data));
    ws.addEventListener("close", close);
    ws.addEventListener("error", close);
    if (earlyData?.length) receive(earlyData);
  });
}

// worker.js
import net from "node:net";
import tls from "node:tls";
import { Readable, Writable } from "node:stream";
import { Writable as Writable2 } from "node:stream";
import { EventEmitter } from "node:events";
import { Socket } from "node:net";
import { Socket as Socket2 } from "node:net";
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var sockets_exports = {};
__export(sockets_exports, {
  connect: () => connect,
  default: () => sockets_default
});
function connect(address, options = {}) {
  let hostname, port, secure = options.secureTransport === "on";
  if (typeof address === "string") {
    const parts = address.split(":");
    hostname = parts[0];
    port = parseInt(parts[1] || "80", 10);
  } else if (typeof address === "object" && address !== null) {
    hostname = String(address.hostname || address.host || "127.0.0.1").replace(/^\[|\]$/g, "");
    port = typeof address.port === "number" ? address.port : parseInt(address.port || "80", 10);
    secure ||= address.secureTransport === "on" || address.secureTransport === "starttls";
  } else {
    throw new Error("Invalid address argument for connect()");
  }
  let sock;
  if (secure) {
    sock = tls.connect({ host: hostname, port, rejectUnauthorized: false });
  } else {
    sock = net.createConnection({ host: hostname, port });
  }
  sock.setNoDelay(true);
  const opened = new Promise((resolve, reject) => {
    sock.once("connect", () => resolve({ remoteAddress: sock.remoteAddress, remotePort: sock.remotePort }));
    sock.once("secureConnect", () => resolve({ remoteAddress: sock.remoteAddress, remotePort: sock.remotePort }));
    sock.once("error", (err) => reject(err));
  });
  const closed = new Promise((resolve) => {
    sock.once("close", (hadError) => resolve({ hadError }));
    sock.once("end", () => resolve({ hadError: false }));
  });
  const readable = Readable.toWeb(sock);
  const writable = Writable.toWeb(sock);
  return {
    opened,
    closed,
    readable,
    writable,
    close: /* @__PURE__ */ __name(() => {
      try {
        sock.destroy();
      } catch (_) {
      }
    }, "close"),
    startTls: /* @__PURE__ */ __name((tlsOptions = {}) => {
      const tlsSocket = tls.connect({
        socket: sock,
        host: hostname,
        rejectUnauthorized: false,
        ...tlsOptions
      });
      return {
        readable: Readable.toWeb(tlsSocket),
        writable: Writable.toWeb(tlsSocket)
      };
    }, "startTls")
  };
}
var sockets_default;
var init_sockets = __esm({
  "../lib/sockets.mjs"() {
    init_functionsRoutes_0_6698010974737841();
    __name(connect, "connect");
    sockets_default = { connect };
  }
});
function createNotImplementedError(name) {
  return new Error(`[unenv] ${name} is not implemented yet!`);
}
function notImplemented(name) {
  const fn = /* @__PURE__ */ __name2(() => {
    throw createNotImplementedError(name);
  }, "fn");
  return Object.assign(fn, { __unenv__: true });
}
function notImplementedClass(name) {
  return class {
    __unenv__ = true;
    constructor() {
      throw new Error(`[unenv] ${name} is not implemented yet!`);
    }
  };
}
function getKV(env2) {
  return env2.MKV ?? env2.BK_KV ?? env2.WD_KV;
}
function generateRandomToken(length = 16) {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let result = "";
  const randomValues = new Uint8Array(length);
  crypto.getRandomValues(randomValues);
  for (let i = 0; i < length; i++) {
    result += chars[randomValues[i] % chars.length];
  }
  return result;
}
function generateRandomPassword(length = 12) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";
  let result = "";
  const randomValues = new Uint8Array(length);
  crypto.getRandomValues(randomValues);
  for (let i = 0; i < length; i++) {
    result += chars[randomValues[i] % chars.length];
  }
  return result;
}
function invalidateSettingsCache() {
  cachedSettings = null;
  cachedSettingsTimestamp = 0;
}
var SETTINGS_SNAPSHOT_MAX_AGE_MS = 36e5;
var SETTINGS_FIELDS = ["vlessUuid", "trojanPassword", "proxyPath", "proxyIp", "relayIp", "nat64Prefixes", "subToken", "dnsDoH", "allowLANConnection", "fragmentEnabled", "fragmentPackets", "fragmentLength", "fragmentInterval", "routingPreset", "warpPrivateKey", "warpPeerPublicKey", "warpIPv6", "warpReserved", "warpProEnabled", "warpAmneziaVersion", "warpNoiseCount", "warpNoiseMin", "warpNoiseMax", "warpNoiseDelay", "warpAmneziaS1", "warpAmneziaS2", "warpAmneziaH1", "warpAmneziaH2", "warpAmneziaH3", "warpAmneziaH4", "chainEnabled", "chainType", "chainAddress", "chainPort", "chainAuth", "chainPath", "chainSecurity", "chainTransport", "chainSni", "chainHost", "nodeShareToken", "domainFrontingEnabled", "frontingSni", "frontingHost", "frontingCleanIps", "staticIpList", "openvpnEnabled", "openvpnPort", "openvpnProto", "openvpnCipher", "anytlsFingerprint", "anytlsAlpn", "xhttpEnabled", "xhttpPath", "xhttpMode", "httpUpgradeEnabled", "ssEnabled", "ssPassword", "ssMethod", "dnsCustom", "clientDnsSettings", "tlsFingerprint", "echConfigList", "finalMask", "cipherSuites"];
var FF_FINAL_MASK = '{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["5","94","1"],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","lengths":["109","1"],"delays":["1"],"maxSplit":"355"}}]}';
var FF_CIPHER_SUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256";
var TLS_PRESETS = {
  "default": { label: "Default (Chrome, no tricks)", tlsFingerprint: "chrome", echConfigList: "", finalMask: "", cipherSuites: "" },
  "mci-ech": { label: "MCI (Hamrah-e Aval): ECH", address: "188.114.97.6", tlsFingerprint: "chrome", echConfigList: "cloudflare-ech.com+udp://1.1.1.1", finalMask: "", cipherSuites: "" },
  "mci-ipv6": { label: "MCI: IPv6 (domain not filtered)", address: "2a06:98c1:3121::7", tlsFingerprint: "chrome", echConfigList: "", finalMask: "", cipherSuites: "" },
  "mci-ipv6-ff": { label: "MCI: IPv6 + F&F (domain filtered)", address: "2a06:98c1:3121::7", tlsFingerprint: "chrome", echConfigList: "", finalMask: FF_FINAL_MASK, cipherSuites: "" },
  "irancell-ff": { label: "Irancell: F&F", address: "188.114.97.6", tlsFingerprint: "unsafe", echConfigList: "", finalMask: FF_FINAL_MASK, cipherSuites: FF_CIPHER_SUITES }
};
var TLS_FINGERPRINTS = ["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "randomizednoalpn", "unsafe"];
async function readSettingsValues(kv) {
  const useSnapshot = !kv.envOverrides;
  if (useSnapshot) {
    let snapshot = null;
    try {
      snapshot = JSON.parse(await kv.get(KV_KEYS.settingsSnapshot) || "null");
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
    const complete = ["vlessUuid", "trojanPassword", "subToken", "nodeShareToken"].every((field) => snapshot?.values?.[KV_KEYS[field]]);
    if (complete && Date.now() - snapshot.builtAt < SETTINGS_SNAPSHOT_MAX_AGE_MS) return snapshot.values;
  }
  const keys = SETTINGS_FIELDS.map((field) => KV_KEYS[field]);
  const found = await Promise.all(keys.map((key) => kv.get(key)));
  const values = Object.fromEntries(keys.map((key, i) => [key, found[i]]));
  if (useSnapshot) {
    try {
      await kv.put(KV_KEYS.settingsSnapshot, JSON.stringify({ builtAt: Date.now(), values }));
    } catch (err) {
      console.warn("Could not store the settings snapshot:", err?.message || err);
    }
  }
  return values;
}
async function settingsChanged(kv, items) {
  invalidateSettingsCache();
  if (kv.envOverrides || !items.length) return;
  try {
    const snapshot = JSON.parse(await kv.get(KV_KEYS.settingsSnapshot) || "null");
    if (!snapshot?.values) return;
    const settingsKeys = new Set(SETTINGS_FIELDS.map((field) => KV_KEYS[field]));
    for (const { key, value } of items) if (settingsKeys.has(key)) snapshot.values[key] = value;
    await kv.put(KV_KEYS.settingsSnapshot, JSON.stringify(snapshot));
  } catch (err) {
    console.warn("Could not update the settings snapshot, dropping it:", err?.message || err);
    try {
      await kv.delete(KV_KEYS.settingsSnapshot);
    } catch {
    }
  }
}
function staleSettings(now, err) {
  if (!cachedSettings) throw new Error(`Settings unavailable, KV read failed: ${err?.message || err}`);
  console.warn("KV read failed, serving cached settings:", err?.message || err);
  cachedSettingsTimestamp = now;
  return cachedSettings;
}
async function getOrInitSettings(env2) {
  const now = Date.now();
  if (cachedSettings && now - cachedSettingsTimestamp < CACHE_TTL_MS) {
    return cachedSettings;
  }
  const kv = getKV(env2);
  let vlessUuid = null;
  let trojanPassword = null;
  let proxyPath = null;
  let proxyIp = null;
  let relayIp = null;
  let nat64Str = null;
  let subToken = null;
  let dnsDoH = null;
  let allowLANConnectionStr = null;
  let fragmentEnabledStr = null;
  let fragmentPackets = null;
  let fragmentLength = null;
  let fragmentInterval = null;
  let routingPresetStr = null;
  let warpPrivateKey = null;
  let warpPeerPublicKey = null;
  let warpIPv6 = null;
  let warpReserved = null;
  let warpProEnabledStr = null;
  let warpAmneziaVersion = null;
  let warpNoiseCount = null;
  let warpNoiseMin = null;
  let warpNoiseMax = null;
  let warpNoiseDelay = null;
  let warpAmneziaS1 = null;
  let warpAmneziaS2 = null;
  let warpAmneziaH1 = null;
  let warpAmneziaH2 = null;
  let warpAmneziaH3 = null;
  let warpAmneziaH4 = null;
  let chainEnabledStr = null;
  let chainTypeStr = null;
  let chainAddress = null;
  let chainPortStr = null;
  let chainAuth = null;
  let chainPath = null;
  let chainSecurityStr = null;
  let chainTransportStr = null;
  let chainSni = null;
  let chainHost = null;
  let nodeShareToken = null;
  let domainFrontingEnabledStr = null;
  let frontingSni = null;
  let frontingHost = null;
  let frontingCleanIps = null;
  let staticIpList = null;
  let openvpnEnabledStr = null;
  let openvpnPort = null;
  let openvpnProto = null;
  let openvpnCipher = null;
  let anytlsFingerprint = null;
  let anytlsAlpn = null;
  let xhttpEnabledStr = null;
  let xhttpPath = null;
  let xhttpMode = null;
  let httpUpgradeEnabledStr = null;
  let ssEnabledStr = null;
  let ssPassword = null;
  let ssMethod = null;
  let dnsCustom = null;
  let clientDnsSettings = null;
  let tlsFingerprint = null;
  let echConfigList = null;
  let finalMask = null;
  let cipherSuites = null;
  if (kv) {
    try {
      [
        vlessUuid,
        trojanPassword,
        proxyPath,
        proxyIp,
        relayIp,
        nat64Str,
        subToken,
        dnsDoH,
        allowLANConnectionStr,
        fragmentEnabledStr,
        fragmentPackets,
        fragmentLength,
        fragmentInterval,
        routingPresetStr,
        warpPrivateKey,
        warpPeerPublicKey,
        warpIPv6,
        warpReserved,
        warpProEnabledStr,
        warpAmneziaVersion,
        warpNoiseCount,
        warpNoiseMin,
        warpNoiseMax,
        warpNoiseDelay,
        warpAmneziaS1,
        warpAmneziaS2,
        warpAmneziaH1,
        warpAmneziaH2,
        warpAmneziaH3,
        warpAmneziaH4,
        chainEnabledStr,
        chainTypeStr,
        chainAddress,
        chainPortStr,
        chainAuth,
        chainPath,
        chainSecurityStr,
        chainTransportStr,
        chainSni,
        chainHost,
        nodeShareToken,
        domainFrontingEnabledStr,
        frontingSni,
        frontingHost,
        frontingCleanIps,
        staticIpList,
        openvpnEnabledStr,
        openvpnPort,
        openvpnProto,
        openvpnCipher,
        anytlsFingerprint,
        anytlsAlpn,
        xhttpEnabledStr,
        xhttpPath,
        xhttpMode,
        httpUpgradeEnabledStr,
        ssEnabledStr,
        ssPassword,
        ssMethod,
        dnsCustom,
        clientDnsSettings,
        tlsFingerprint,
        echConfigList,
        finalMask,
        cipherSuites
      ] = await readSettingsValues(kv).then((values) => SETTINGS_FIELDS.map((field) => values[KV_KEYS[field]] ?? null));
    } catch (err) {
      return staleSettings(now, err);
    }
  }
  const missingKeysToPersist = [];
  if (!vlessUuid || vlessUuid.trim().length === 0) {
    vlessUuid = crypto.randomUUID();
    missingKeysToPersist.push({ key: KV_KEYS.vlessUuid, value: vlessUuid });
  }
  if (!trojanPassword || trojanPassword.trim().length === 0) {
    trojanPassword = `wd_${generateRandomPassword(16)}`;
    missingKeysToPersist.push({ key: KV_KEYS.trojanPassword, value: trojanPassword });
  }
  if (!subToken || subToken.trim().length === 0) {
    subToken = generateRandomToken(16);
    missingKeysToPersist.push({ key: KV_KEYS.subToken, value: subToken });
  }
  if (!nodeShareToken || nodeShareToken.trim().length === 0) {
    nodeShareToken = generateRandomToken(24);
    missingKeysToPersist.push({ key: KV_KEYS.nodeShareToken, value: nodeShareToken });
  }
  if (missingKeysToPersist.length > 0 && kv) {
    const persisted = [];
    for (const item of missingKeysToPersist) {
      try {
        await kv.put(item.key, item.value);
        persisted.push(item);
      } catch (saveErr) {
        console.warn(`Failed to persist initial key ${item.key} to KV:`, saveErr?.message || saveErr);
        if (saveErr?.message?.toLowerCase().includes("limit exceeded") || saveErr?.message?.toLowerCase().includes("quota")) {
          console.error("Cloudflare KV daily put limit exceeded during first-run initialization.");
          break;
        }
      }
    }
    await settingsChanged(kv, persisted);
  }
  const effectiveProxyPath = proxyPath && proxyPath.trim().length > 0 ? proxyPath.trim().startsWith("/") ? proxyPath.trim() : `/${proxyPath.trim()}` : APP_CONFIG.defaultProxyPath;
  const effectiveDnsDoH = dnsDoH && dnsDoH.trim().length > 0 ? dnsDoH.trim() : APP_CONFIG.defaultDohUpstream;
  const effectiveFragmentPackets = fragmentPackets && fragmentPackets.trim().length > 0 ? fragmentPackets.trim() : "tlshello";
  const effectiveFragmentLength = fragmentLength && fragmentLength.trim().length > 0 ? fragmentLength.trim() : "100-200";
  const effectiveFragmentInterval = fragmentInterval && fragmentInterval.trim().length > 0 ? fragmentInterval.trim() : "10-20";
  const validRoutingPresets = ["off", ...Object.keys(BYPASS_PRESETS), "block-ads"];
  const routingPreset = routingPresetStr && validRoutingPresets.includes(routingPresetStr) ? routingPresetStr : "off";
  const effectiveWarpPeerKey = warpPeerPublicKey && warpPeerPublicKey.trim().length > 0 ? warpPeerPublicKey.trim() : APP_CONFIG.defaultWarpPeerPublicKey;
  const validChainTypes = ["vless", "trojan", "ss", "socks", "http"];
  const chainType = chainTypeStr && validChainTypes.includes(chainTypeStr) ? chainTypeStr : "socks";
  const chainPort = chainPortStr ? parseInt(chainPortStr, 10) || 1080 : 1080;
  const settings = {
    vlessUuid: vlessUuid.trim(),
    trojanPassword: trojanPassword.trim(),
    proxyPath: effectiveProxyPath,
    proxyIp: proxyIp ? proxyIp.trim() : "",
    // Panel value wins; RELAY_IP is what deploy.mjs sets on Workers/Pages.
    relayIp: relayIp && relayIp.trim() ? relayIp.trim() : String(env2.RELAY_IP || "").trim(),
    // Used when no relay is set: public NAT64 gateways reach Cloudflare IPs over IPv6 (BPB's method).
    nat64Prefixes: String(nat64Str ?? env2.NAT64_PREFIXES ?? DEFAULT_NAT64_PREFIXES).split(/[\s,]+/).map((p) => p.replace(/^\[|\]$/g, "").replace(/\/96$/, "")).filter((p) => p.endsWith("::")),
    subToken: subToken.trim(),
    dnsDoH: effectiveDnsDoH,
    allowLANConnection: allowLANConnectionStr === "true",
    fragmentEnabled: fragmentEnabledStr === "true",
    fragmentPackets: effectiveFragmentPackets,
    fragmentLength: effectiveFragmentLength,
    fragmentInterval: effectiveFragmentInterval,
    routingPreset,
    warpPrivateKey: warpPrivateKey ? warpPrivateKey.trim() : "",
    warpPeerPublicKey: effectiveWarpPeerKey,
    // WARP registration returns a bare IPv6; sing-box and WireGuard reject it without a prefix.
    warpIPv6: warpIPv6 && warpIPv6.trim() ? warpIPv6.includes("/") ? warpIPv6.trim() : `${warpIPv6.trim()}/128` : "",
    warpReserved: warpReserved ? warpReserved.trim() : "",
    // Warp Pro
    warpProEnabled: warpProEnabledStr === "true",
    warpAmneziaVersion: warpAmneziaVersion ? warpAmneziaVersion.trim() : "2",
    warpNoiseCount: warpNoiseCount ? warpNoiseCount.trim() : "5",
    warpNoiseMin: warpNoiseMin ? warpNoiseMin.trim() : "10",
    warpNoiseMax: warpNoiseMax ? warpNoiseMax.trim() : "50",
    warpNoiseDelay: warpNoiseDelay ? warpNoiseDelay.trim() : "20",
    warpAmneziaS1: warpAmneziaS1 ? warpAmneziaS1.trim() : "15",
    warpAmneziaS2: warpAmneziaS2 ? warpAmneziaS2.trim() : "25",
    warpAmneziaH1: warpAmneziaH1 ? warpAmneziaH1.trim() : "1",
    warpAmneziaH2: warpAmneziaH2 ? warpAmneziaH2.trim() : "2",
    warpAmneziaH3: warpAmneziaH3 ? warpAmneziaH3.trim() : "3",
    warpAmneziaH4: warpAmneziaH4 ? warpAmneziaH4.trim() : "4",
    // Chain Proxy
    chainEnabled: chainEnabledStr === "true",
    chainType,
    chainAddress: chainAddress ? chainAddress.trim() : "",
    chainPort,
    chainAuth: chainAuth ? chainAuth.trim() : "",
    chainPath: chainPath ? chainPath.trim() : "",
    chainSecurity: chainSecurityStr === "tls" ? "tls" : "none",
    chainTransport: chainTransportStr === "ws" ? "ws" : "tcp",
    chainSni: chainSni ? chainSni.trim() : "",
    chainHost: chainHost ? chainHost.trim() : "",
    // Node Share
    nodeShareToken: nodeShareToken.trim(),
    // New Feature Defaults
    domainFrontingEnabled: domainFrontingEnabledStr === "true",
    frontingSni: frontingSni ? frontingSni.trim() : "cdnjs.cloudflare.com",
    frontingHost: frontingHost ? frontingHost.trim() : "",
    frontingCleanIps: frontingCleanIps ? frontingCleanIps.trim() : "104.16.1.1,104.19.241.93,172.67.180.1,162.159.138.6",
    staticIpList: staticIpList ? staticIpList.trim() : "",
    openvpnEnabled: openvpnEnabledStr !== "false",
    openvpnPort: openvpnPort ? openvpnPort.trim() : "443",
    openvpnProto: openvpnProto ? openvpnProto.trim() : "tcp",
    openvpnCipher: openvpnCipher ? openvpnCipher.trim() : "AES-256-GCM",
    anytlsFingerprint: anytlsFingerprint ? anytlsFingerprint.trim() : "chrome",
    anytlsAlpn: anytlsAlpn ? anytlsAlpn.trim() : "h2,http/1.1",
    xhttpEnabled: xhttpEnabledStr !== "false",
    xhttpPath: xhttpPath ? xhttpPath.trim() : "/pars-xhttp",
    xhttpMode: xhttpMode ? xhttpMode.trim() : "stream-one",
    httpUpgradeEnabled: httpUpgradeEnabledStr !== "false",
    ssEnabled: ssEnabledStr !== "false",
    ssPassword: ssPassword ? ssPassword.trim() : "Pars Proxy-" + (vlessUuid ? vlessUuid.slice(0, 8) : "Pass2026"),
    ssMethod: ssMethod ? ssMethod.trim() : "chacha20-ietf-poly1305",
    dnsCustom: dnsCustom ? dnsCustom.trim() : "",
    clientDns: readDns(clientDnsSettings),
    // Client TLS for the Xray outputs (share links + Xray JSON); see TLS_PRESETS.
    tlsFingerprint: tlsFingerprint ? tlsFingerprint.trim() : "chrome",
    echConfigList: echConfigList ? echConfigList.trim() : "",
    finalMask: finalMask ? finalMask.trim() : "",
    cipherSuites: cipherSuites ? cipherSuites.trim() : ""
  };
  cachedSettings = settings;
  cachedSettingsTimestamp = now;
  return settings;
}
function handleHealth(request, env2) {
  const healthData = {
    ok: true,
    name: "Pars Proxy",
    version: APP_CONFIG.version,
    tagline: APP_CONFIG.tagline,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    status: "healthy"
  };
  return new Response(JSON.stringify(healthData, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store"
    }
  });
}
async function handleProxyDebug(request, env2) {
  const url = new URL(request.url);
  const token = url.searchParams.get("token");
  const settings = await getOrInitSettings(env2);
  if (!token || !constantTimeEquals(token, settings.subToken)) {
    return new Response(
      JSON.stringify(
        {
          error: "Unauthorized",
          message: "A valid ?token=<subToken> query parameter is required."
        },
        null,
        2
      ),
      {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      }
    );
  }
  const debugData = {
    ok: true,
    version: APP_CONFIG.version,
    proxyPath: settings.proxyPath,
    uuidPrefix8: settings.vlessUuid.slice(0, 8),
    earlyDataSupported: true,
    ports: [443, 2053, 2083, 2087, 2096, 8443]
  };
  return new Response(JSON.stringify(debugData, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*"
    }
  });
}
function concat(...buffers) {
  const size = buffers.reduce((acc, { length }) => acc + length, 0);
  const buf = new Uint8Array(size);
  let i = 0;
  for (const buffer of buffers) {
    buf.set(buffer, i);
    i += buffer.length;
  }
  return buf;
}
function unusable(name, prop = "algorithm.name") {
  return new TypeError(`CryptoKey does not support this operation, its ${prop} must be ${name}`);
}
function isAlgorithm(algorithm, name) {
  return algorithm.name === name;
}
function getHashLength(hash) {
  return parseInt(hash.name.slice(4), 10);
}
function getNamedCurve(alg) {
  switch (alg) {
    case "ES256":
      return "P-256";
    case "ES384":
      return "P-384";
    case "ES512":
      return "P-521";
    default:
      throw new Error("unreachable");
  }
}
function checkUsage(key, usages) {
  if (usages.length && !usages.some((expected) => key.usages.includes(expected))) {
    let msg = "CryptoKey does not support this operation, its usages must include ";
    if (usages.length > 2) {
      const last = usages.pop();
      msg += `one of ${usages.join(", ")}, or ${last}.`;
    } else if (usages.length === 2) {
      msg += `one of ${usages[0]} or ${usages[1]}.`;
    } else {
      msg += `${usages[0]}.`;
    }
    throw new TypeError(msg);
  }
}
function checkSigCryptoKey(key, alg, ...usages) {
  switch (alg) {
    case "HS256":
    case "HS384":
    case "HS512": {
      if (!isAlgorithm(key.algorithm, "HMAC"))
        throw unusable("HMAC");
      const expected = parseInt(alg.slice(2), 10);
      const actual = getHashLength(key.algorithm.hash);
      if (actual !== expected)
        throw unusable(`SHA-${expected}`, "algorithm.hash");
      break;
    }
    case "RS256":
    case "RS384":
    case "RS512": {
      if (!isAlgorithm(key.algorithm, "RSASSA-PKCS1-v1_5"))
        throw unusable("RSASSA-PKCS1-v1_5");
      const expected = parseInt(alg.slice(2), 10);
      const actual = getHashLength(key.algorithm.hash);
      if (actual !== expected)
        throw unusable(`SHA-${expected}`, "algorithm.hash");
      break;
    }
    case "PS256":
    case "PS384":
    case "PS512": {
      if (!isAlgorithm(key.algorithm, "RSA-PSS"))
        throw unusable("RSA-PSS");
      const expected = parseInt(alg.slice(2), 10);
      const actual = getHashLength(key.algorithm.hash);
      if (actual !== expected)
        throw unusable(`SHA-${expected}`, "algorithm.hash");
      break;
    }
    case "EdDSA": {
      if (key.algorithm.name !== "Ed25519" && key.algorithm.name !== "Ed448") {
        throw unusable("Ed25519 or Ed448");
      }
      break;
    }
    case "Ed25519": {
      if (!isAlgorithm(key.algorithm, "Ed25519"))
        throw unusable("Ed25519");
      break;
    }
    case "ES256":
    case "ES384":
    case "ES512": {
      if (!isAlgorithm(key.algorithm, "ECDSA"))
        throw unusable("ECDSA");
      const expected = getNamedCurve(alg);
      const actual = key.algorithm.namedCurve;
      if (actual !== expected)
        throw unusable(expected, "algorithm.namedCurve");
      break;
    }
    default:
      throw new TypeError("CryptoKey does not support this operation");
  }
  checkUsage(key, usages);
}
function message(msg, actual, ...types2) {
  types2 = types2.filter(Boolean);
  if (types2.length > 2) {
    const last = types2.pop();
    msg += `one of type ${types2.join(", ")}, or ${last}.`;
  } else if (types2.length === 2) {
    msg += `one of type ${types2[0]} or ${types2[1]}.`;
  } else {
    msg += `of type ${types2[0]}.`;
  }
  if (actual == null) {
    msg += ` Received ${actual}`;
  } else if (typeof actual === "function" && actual.name) {
    msg += ` Received function ${actual.name}`;
  } else if (typeof actual === "object" && actual != null) {
    if (actual.constructor?.name) {
      msg += ` Received an instance of ${actual.constructor.name}`;
    }
  }
  return msg;
}
function withAlg(alg, actual, ...types2) {
  return message(`Key for the ${alg} algorithm must be `, actual, ...types2);
}
function isObjectLike(value) {
  return typeof value === "object" && value !== null;
}
function isObject(input) {
  if (!isObjectLike(input) || Object.prototype.toString.call(input) !== "[object Object]") {
    return false;
  }
  if (Object.getPrototypeOf(input) === null) {
    return true;
  }
  let proto = input;
  while (Object.getPrototypeOf(proto) !== null) {
    proto = Object.getPrototypeOf(proto);
  }
  return Object.getPrototypeOf(input) === proto;
}
function isJWK(key) {
  return isObject(key) && typeof key.kty === "string";
}
function isPrivateJWK(key) {
  return key.kty !== "oct" && typeof key.d === "string";
}
function isPublicJWK(key) {
  return key.kty !== "oct" && typeof key.d === "undefined";
}
function isSecretJWK(key) {
  return isJWK(key) && key.kty === "oct" && typeof key.k === "string";
}
function subtleMapping(jwk) {
  let algorithm;
  let keyUsages;
  switch (jwk.kty) {
    case "RSA": {
      switch (jwk.alg) {
        case "PS256":
        case "PS384":
        case "PS512":
          algorithm = { name: "RSA-PSS", hash: `SHA-${jwk.alg.slice(-3)}` };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "RS256":
        case "RS384":
        case "RS512":
          algorithm = { name: "RSASSA-PKCS1-v1_5", hash: `SHA-${jwk.alg.slice(-3)}` };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "RSA-OAEP":
        case "RSA-OAEP-256":
        case "RSA-OAEP-384":
        case "RSA-OAEP-512":
          algorithm = {
            name: "RSA-OAEP",
            hash: `SHA-${parseInt(jwk.alg.slice(-3), 10) || 1}`
          };
          keyUsages = jwk.d ? ["decrypt", "unwrapKey"] : ["encrypt", "wrapKey"];
          break;
        default:
          throw new JOSENotSupported('Invalid or unsupported JWK "alg" (Algorithm) Parameter value');
      }
      break;
    }
    case "EC": {
      switch (jwk.alg) {
        case "ES256":
          algorithm = { name: "ECDSA", namedCurve: "P-256" };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "ES384":
          algorithm = { name: "ECDSA", namedCurve: "P-384" };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "ES512":
          algorithm = { name: "ECDSA", namedCurve: "P-521" };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "ECDH-ES":
        case "ECDH-ES+A128KW":
        case "ECDH-ES+A192KW":
        case "ECDH-ES+A256KW":
          algorithm = { name: "ECDH", namedCurve: jwk.crv };
          keyUsages = jwk.d ? ["deriveBits"] : [];
          break;
        default:
          throw new JOSENotSupported('Invalid or unsupported JWK "alg" (Algorithm) Parameter value');
      }
      break;
    }
    case "OKP": {
      switch (jwk.alg) {
        case "Ed25519":
          algorithm = { name: "Ed25519" };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "EdDSA":
          algorithm = { name: jwk.crv };
          keyUsages = jwk.d ? ["sign"] : ["verify"];
          break;
        case "ECDH-ES":
        case "ECDH-ES+A128KW":
        case "ECDH-ES+A192KW":
        case "ECDH-ES+A256KW":
          algorithm = { name: jwk.crv };
          keyUsages = jwk.d ? ["deriveBits"] : [];
          break;
        default:
          throw new JOSENotSupported('Invalid or unsupported JWK "alg" (Algorithm) Parameter value');
      }
      break;
    }
    default:
      throw new JOSENotSupported('Invalid or unsupported JWK "kty" (Key Type) Parameter value');
  }
  return { algorithm, keyUsages };
}
async function importJWK(jwk, alg) {
  if (!isObject(jwk)) {
    throw new TypeError("JWK must be an object");
  }
  alg || (alg = jwk.alg);
  switch (jwk.kty) {
    case "oct":
      if (typeof jwk.k !== "string" || !jwk.k) {
        throw new TypeError('missing "k" (Key Value) Parameter value');
      }
      return decode(jwk.k);
    case "RSA":
      if ("oth" in jwk && jwk.oth !== void 0) {
        throw new JOSENotSupported('RSA JWK "oth" (Other Primes Info) Parameter value is not supported');
      }
    case "EC":
    case "OKP":
      return jwk_to_key_default({ ...jwk, alg });
    default:
      throw new JOSENotSupported('Unsupported "kty" (Key Type) Parameter value');
  }
}
function checkKeyType(allowJwk, alg, key, usage) {
  const symmetric = alg.startsWith("HS") || alg === "dir" || alg.startsWith("PBES2") || /^A\d{3}(?:GCM)?KW$/.test(alg);
  if (symmetric) {
    symmetricTypeCheck(alg, key, usage, allowJwk);
  } else {
    asymmetricTypeCheck(alg, key, usage, allowJwk);
  }
}
function validateCrit(Err, recognizedDefault, recognizedOption, protectedHeader, joseHeader) {
  if (joseHeader.crit !== void 0 && protectedHeader?.crit === void 0) {
    throw new Err('"crit" (Critical) Header Parameter MUST be integrity protected');
  }
  if (!protectedHeader || protectedHeader.crit === void 0) {
    return /* @__PURE__ */ new Set();
  }
  if (!Array.isArray(protectedHeader.crit) || protectedHeader.crit.length === 0 || protectedHeader.crit.some((input) => typeof input !== "string" || input.length === 0)) {
    throw new Err('"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present');
  }
  let recognized;
  if (recognizedOption !== void 0) {
    recognized = new Map([...Object.entries(recognizedOption), ...recognizedDefault.entries()]);
  } else {
    recognized = recognizedDefault;
  }
  for (const parameter of protectedHeader.crit) {
    if (!recognized.has(parameter)) {
      throw new JOSENotSupported(`Extension Header Parameter "${parameter}" is not recognized`);
    }
    if (joseHeader[parameter] === void 0) {
      throw new Err(`Extension Header Parameter "${parameter}" is missing`);
    }
    if (recognized.get(parameter) && protectedHeader[parameter] === void 0) {
      throw new Err(`Extension Header Parameter "${parameter}" MUST be integrity protected`);
    }
  }
  return new Set(protectedHeader.crit);
}
function subtleDsa(alg, algorithm) {
  const hash = `SHA-${alg.slice(-3)}`;
  switch (alg) {
    case "HS256":
    case "HS384":
    case "HS512":
      return { hash, name: "HMAC" };
    case "PS256":
    case "PS384":
    case "PS512":
      return { hash, name: "RSA-PSS", saltLength: alg.slice(-3) >> 3 };
    case "RS256":
    case "RS384":
    case "RS512":
      return { hash, name: "RSASSA-PKCS1-v1_5" };
    case "ES256":
    case "ES384":
    case "ES512":
      return { hash, name: "ECDSA", namedCurve: algorithm.namedCurve };
    case "Ed25519":
      return { name: "Ed25519" };
    case "EdDSA":
      return { name: algorithm.name };
    default:
      throw new JOSENotSupported(`alg ${alg} is not supported either by JOSE or your javascript runtime`);
  }
}
async function getCryptoKey(alg, key, usage) {
  if (usage === "sign") {
    key = await normalize_key_default.normalizePrivateKey(key, alg);
  }
  if (usage === "verify") {
    key = await normalize_key_default.normalizePublicKey(key, alg);
  }
  if (isCryptoKey(key)) {
    checkSigCryptoKey(key, alg, usage);
    return key;
  }
  if (key instanceof Uint8Array) {
    if (!alg.startsWith("HS")) {
      throw new TypeError(invalid_key_input_default(key, ...types));
    }
    return webcrypto_default.subtle.importKey("raw", key, { hash: `SHA-${alg.slice(-3)}`, name: "HMAC" }, false, [usage]);
  }
  throw new TypeError(invalid_key_input_default(key, ...types, "Uint8Array", "JSON Web Key"));
}
async function flattenedVerify(jws, key, options) {
  if (!isObject(jws)) {
    throw new JWSInvalid("Flattened JWS must be an object");
  }
  if (jws.protected === void 0 && jws.header === void 0) {
    throw new JWSInvalid('Flattened JWS must have either of the "protected" or "header" members');
  }
  if (jws.protected !== void 0 && typeof jws.protected !== "string") {
    throw new JWSInvalid("JWS Protected Header incorrect type");
  }
  if (jws.payload === void 0) {
    throw new JWSInvalid("JWS Payload missing");
  }
  if (typeof jws.signature !== "string") {
    throw new JWSInvalid("JWS Signature missing or incorrect type");
  }
  if (jws.header !== void 0 && !isObject(jws.header)) {
    throw new JWSInvalid("JWS Unprotected Header incorrect type");
  }
  let parsedProt = {};
  if (jws.protected) {
    try {
      const protectedHeader = decode(jws.protected);
      parsedProt = JSON.parse(decoder.decode(protectedHeader));
    } catch {
      throw new JWSInvalid("JWS Protected Header is invalid");
    }
  }
  if (!is_disjoint_default(parsedProt, jws.header)) {
    throw new JWSInvalid("JWS Protected and JWS Unprotected Header Parameter names must be disjoint");
  }
  const joseHeader = {
    ...parsedProt,
    ...jws.header
  };
  const extensions = validate_crit_default(JWSInvalid, /* @__PURE__ */ new Map([["b64", true]]), options?.crit, parsedProt, joseHeader);
  let b64 = true;
  if (extensions.has("b64")) {
    b64 = parsedProt.b64;
    if (typeof b64 !== "boolean") {
      throw new JWSInvalid('The "b64" (base64url-encode payload) Header Parameter must be a boolean');
    }
  }
  const { alg } = joseHeader;
  if (typeof alg !== "string" || !alg) {
    throw new JWSInvalid('JWS "alg" (Algorithm) Header Parameter missing or invalid');
  }
  const algorithms = options && validate_algorithms_default("algorithms", options.algorithms);
  if (algorithms && !algorithms.has(alg)) {
    throw new JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  }
  if (b64) {
    if (typeof jws.payload !== "string") {
      throw new JWSInvalid("JWS Payload must be a string");
    }
  } else if (typeof jws.payload !== "string" && !(jws.payload instanceof Uint8Array)) {
    throw new JWSInvalid("JWS Payload must be a string or an Uint8Array instance");
  }
  let resolvedKey = false;
  if (typeof key === "function") {
    key = await key(parsedProt, jws);
    resolvedKey = true;
    checkKeyTypeWithJwk(alg, key, "verify");
    if (isJWK(key)) {
      key = await importJWK(key, alg);
    }
  } else {
    checkKeyTypeWithJwk(alg, key, "verify");
  }
  const data = concat(encoder.encode(jws.protected ?? ""), encoder.encode("."), typeof jws.payload === "string" ? encoder.encode(jws.payload) : jws.payload);
  let signature;
  try {
    signature = decode(jws.signature);
  } catch {
    throw new JWSInvalid("Failed to base64url decode the signature");
  }
  const verified = await verify_default(alg, key, signature, data);
  if (!verified) {
    throw new JWSSignatureVerificationFailed();
  }
  let payload;
  if (b64) {
    try {
      payload = decode(jws.payload);
    } catch {
      throw new JWSInvalid("Failed to base64url decode the payload");
    }
  } else if (typeof jws.payload === "string") {
    payload = encoder.encode(jws.payload);
  } else {
    payload = jws.payload;
  }
  const result = { payload };
  if (jws.protected !== void 0) {
    result.protectedHeader = parsedProt;
  }
  if (jws.header !== void 0) {
    result.unprotectedHeader = jws.header;
  }
  if (resolvedKey) {
    return { ...result, key };
  }
  return result;
}
async function compactVerify(jws, key, options) {
  if (jws instanceof Uint8Array) {
    jws = decoder.decode(jws);
  }
  if (typeof jws !== "string") {
    throw new JWSInvalid("Compact JWS must be a string or Uint8Array");
  }
  const { 0: protectedHeader, 1: payload, 2: signature, length } = jws.split(".");
  if (length !== 3) {
    throw new JWSInvalid("Invalid Compact JWS");
  }
  const verified = await flattenedVerify({ payload, protected: protectedHeader, signature }, key, options);
  const result = { payload: verified.payload, protectedHeader: verified.protectedHeader };
  if (typeof key === "function") {
    return { ...result, key: verified.key };
  }
  return result;
}
async function jwtVerify(jwt, key, options) {
  const verified = await compactVerify(jwt, key, options);
  if (verified.protectedHeader.crit?.includes("b64") && verified.protectedHeader.b64 === false) {
    throw new JWTInvalid("JWTs MUST NOT use unencoded payload");
  }
  const payload = jwt_claims_set_default(verified.protectedHeader, verified.payload, options);
  const result = { payload, protectedHeader: verified.protectedHeader };
  if (typeof key === "function") {
    return { ...result, key: verified.key };
  }
  return result;
}
function validateInput(label, input) {
  if (!Number.isFinite(input)) {
    throw new TypeError(`Invalid ${label} input`);
  }
  return input;
}
async function getJwtSecret(env2) {
  if (cachedJwtSecret) {
    return cachedJwtSecret;
  }
  if (env2.JWT_SECRET && env2.JWT_SECRET.trim().length > 0) {
    cachedJwtSecret = env2.JWT_SECRET.trim();
    return cachedJwtSecret;
  }
  const kv = getKV(env2);
  if (kv) {
    try {
      const stored = await kv.get(KV_KEYS.jwtSecret);
      if (stored && stored.trim().length >= 32) {
        cachedJwtSecret = stored.trim();
        return cachedJwtSecret;
      }
      const randomBytes2 = new Uint8Array(36);
      crypto.getRandomValues(randomBytes2);
      const generated = Array.from(randomBytes2, (b) => b.toString(16).padStart(2, "0")).join("");
      try {
        await kv.put(KV_KEYS.jwtSecret, generated);
      } catch (putErr) {
        console.warn("Could not persist JWT secret to KV:", putErr?.message || putErr);
        if (putErr?.message?.toLowerCase().includes("limit exceeded") || putErr?.message?.toLowerCase().includes("quota")) {
          console.error("Cloudflare KV daily put limit exceeded when writing JWT secret.");
        }
      }
      cachedJwtSecret = generated;
      return cachedJwtSecret;
    } catch (err) {
      console.warn("Could not read or initialize JWT secret in KV:", err);
    }
  }
  if (env2.PANEL_PASSWORD && env2.PANEL_PASSWORD.trim().length > 0) {
    console.warn("\u26A0\uFE0F KV unavailable for JWT secret persistence. Deriving the signing key from PANEL_PASSWORD; set JWT_SECRET explicitly for a stable, independent key.");
    const material = new TextEncoder().encode(`parsproxy-jwt-derivation-v1:${env2.PANEL_PASSWORD.trim()}`);
    const digest = await crypto.subtle.digest("SHA-256", material);
    cachedJwtSecret = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    return cachedJwtSecret;
  }
  throw new Error("No JWT signing key available: configure a KV namespace bound as MKV, or set JWT_SECRET, or set PANEL_PASSWORD.");
}
function getSecretKey(secret) {
  if (!secret) throw new Error("Refusing to sign or verify a session with an empty key.");
  return new TextEncoder().encode(secret);
}
async function createSessionToken(user = "admin", secretOrEnv) {
  const secret = typeof secretOrEnv === "string" ? secretOrEnv : await getJwtSecret(secretOrEnv);
  const key = getSecretKey(secret);
  return await new SignJWT({ user }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime(`${APP_CONFIG.sessionMaxAgeSeconds}s`).sign(key);
}
async function verifySessionToken(token, secretOrEnv) {
  try {
    const secret = typeof secretOrEnv === "string" ? secretOrEnv : await getJwtSecret(secretOrEnv);
    const key = getSecretKey(secret);
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["HS256"]
    });
    return {
      user: String(payload.user || "admin"),
      iat: payload.iat,
      exp: payload.exp
    };
  } catch {
    return null;
  }
}
function parseCookies(request) {
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader)
    return {};
  const cookies = {};
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const [name, ...rest] = pair.trim().split("=");
    if (name) {
      cookies[name] = rest.join("=");
    }
  }
  return cookies;
}
function getSessionCookie(request) {
  const cookies = parseCookies(request);
  return cookies[APP_CONFIG.cookieName] || cookies[APP_CONFIG.legacyCookieName];
}
function createSessionCookie(token, isSecure = false) {
  const secureFlag = isSecure ? " Secure;" : "";
  return `${APP_CONFIG.cookieName}=${token}; Path=/; Max-Age=${APP_CONFIG.sessionMaxAgeSeconds}; HttpOnly; SameSite=Lax;${secureFlag}`;
}
function createClearCookie() {
  return `${APP_CONFIG.cookieName}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax;`;
}
function withSecurityHeaders(response) {
  if (!response || response.status === 101 || response.webSocket) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  const isHtml = (headers.get("Content-Type") || "").includes("text/html");
  if (isHtml) {
    headers.set("Content-Security-Policy", [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "form-action 'self'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
      "object-src 'none'"
    ].join("; "));
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"'`]/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "`": "&#96;"
  })[ch]);
}
function constantTimeEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}
function invalidatePasswordCache() {
  cachedPasswordConfigured = null;
  cachedAdminPassword = null;
}
async function hasConfiguredPassword(env2) {
  if (env2.PANEL_PASSWORD && env2.PANEL_PASSWORD.trim().length > 0) {
    return true;
  }
  if (cachedPasswordConfigured !== null) {
    return cachedPasswordConfigured;
  }
  const kv = getKV(env2);
  if (kv) {
    try {
      const kvPassword = await kv.get(KV_KEYS.adminPassword);
      if (kvPassword && kvPassword.trim().length > 0) {
        cachedAdminPassword = kvPassword.trim();
        cachedPasswordConfigured = true;
        return true;
      }
    } catch (err) {
      throw new Error(`Cannot verify the admin password, KV read failed: ${err?.message || err}`);
    }
  }
  cachedPasswordConfigured = false;
  return false;
}
async function getExpectedPassword(env2) {
  if (cachedAdminPassword) {
    return { password: cachedAdminPassword, isConfigured: true };
  }
  const kv = getKV(env2);
  if (kv) {
    try {
      const kvPassword = await kv.get(KV_KEYS.adminPassword);
      if (kvPassword && kvPassword.trim().length > 0) {
        cachedAdminPassword = kvPassword.trim();
        cachedPasswordConfigured = true;
        return { password: cachedAdminPassword, isConfigured: true };
      }
    } catch (err) {
      console.warn("Could not read password from KV:", err);
    }
  }
  if (env2.PANEL_PASSWORD && env2.PANEL_PASSWORD.trim().length > 0) {
    cachedAdminPassword = env2.PANEL_PASSWORD.trim();
    cachedPasswordConfigured = true;
    return { password: cachedAdminPassword, isConfigured: true };
  }
  return { isConfigured: false };
}
var PBKDF2_ITERATIONS = 1e5;
var PBKDF2_PREFIX = "pbkdf2$";
function bytesToB64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function derivePasswordHash(password, salt, iterations = PBKDF2_ITERATIONS) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return new Uint8Array(bits);
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derivePasswordHash(password, salt);
  return `${PBKDF2_PREFIX}${PBKDF2_ITERATIONS}$${bytesToB64(salt)}$${bytesToB64(hash)}`;
}
function isHashedPassword(stored) {
  return typeof stored === "string" && stored.startsWith(PBKDF2_PREFIX);
}
async function verifyPasswordHash(submitted, stored) {
  try {
    const [, iterStr, saltB64, hashB64] = stored.split("$");
    const iterations = Number(iterStr);
    if (!Number.isFinite(iterations) || iterations < 1e4) return false;
    const derived = await derivePasswordHash(submitted, b64ToBytes(saltB64), iterations);
    return constantTimeEquals(bytesToB64(derived), hashB64);
  } catch {
    return false;
  }
}
async function verifyPassword(submitted, env2) {
  if (!submitted)
    return false;
  const { password, isConfigured } = await getExpectedPassword(env2);
  if (!isConfigured || !password) {
    return false;
  }
  const candidate = submitted.trim();
  if (isHashedPassword(password)) {
    return await verifyPasswordHash(candidate, password);
  }
  const ok = constantTimeEquals(candidate, password);
  if (ok) {
    const kv = getKV(env2);
    if (kv) {
      try {
        const stored = await kv.get(KV_KEYS.adminPassword);
        if (stored && !isHashedPassword(stored)) {
          const upgraded = await hashPassword(candidate);
          await kv.put(KV_KEYS.adminPassword, upgraded);
          cachedAdminPassword = upgraded;
        }
      } catch (err) {
        console.warn("Could not upgrade stored password to a hash:", err?.message || err);
      }
    }
  }
  return ok;
}
async function setPassword(newPassword, env2) {
  if (!newPassword || newPassword.trim().length < 8) {
    throw new Error("Password must be at least 8 characters long");
  }
  const kv = getKV(env2);
  if (!kv) {
    throw new Error("KV binding (MKV) is not available");
  }
  try {
    const record = await hashPassword(newPassword.trim());
    await kv.put(KV_KEYS.adminPassword, record);
    cachedAdminPassword = record;
    cachedPasswordConfigured = true;
    return true;
  } catch (err) {
    const msg = err?.message || String(err);
    if (msg.toLowerCase().includes("limit exceeded") || msg.toLowerCase().includes("quota")) {
      throw new Error("KV write quota exceeded \u2014 try again after daily reset");
    }
    throw new Error(`Failed to save password to KV: ${msg}`);
  }
}
function renderPageLayout(options) {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl" id="htmlRoot">
<head>
<script>// Compact QR Code generator (byte mode, ECC level M) - based on the public QR spec.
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
</script>
<script>document.documentElement.classList.add("pp-wait");setTimeout(function(){document.documentElement.classList.remove("pp-wait")},2000)</script>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=5.0">
  <title>${options.title} - Pars Proxy Panel</title>
  <script>(function(){try{var t=localStorage.getItem('ppx-theme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');var r=document.documentElement;r.classList.toggle('dark',t!=='light');r.classList.toggle('ultra',t==='ultra');r.setAttribute('data-theme',t==='light'?'light':'dark')}catch(e){}})();</script>
  <link rel="icon" type="image/svg+xml" href="/assets/logo-dark.svg">
  <link rel="preload" href="/assets/fonts/RokhFaNum-Black.woff" as="font" type="font/woff" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;800&display=swap">
  <link rel="stylesheet" href="/assets/ppx.css?v=6">
  <script src="/assets/qr.js"></script>
</head>
<body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs><symbol id="ic-copy" viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></symbol><symbol id="ic-sparkle" viewBox="0 0 24 24"><path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/><path d="M19 17v4M17 19h4"/></symbol><symbol id="ic-bolt" viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7z"/></symbol><symbol id="ic-alert" viewBox="0 0 24 24"><path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/></symbol><symbol id="ic-qr" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v3M14 20h3M20 20h1"/></symbol><symbol id="ic-dice" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M8.5 8.5h.01M15.5 8.5h.01M12 12h.01M8.5 15.5h.01M15.5 15.5h.01"/></symbol><symbol id="ic-shield" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></symbol><symbol id="ic-link" viewBox="0 0 24 24"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></symbol><symbol id="ic-eye" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></symbol><symbol id="ic-bulb" viewBox="0 0 24 24"><path d="M9 18h6M10 21h4"/><path d="M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2.1h5c0-.9.4-1.6 1-2.1A6 6 0 0 0 12 3z"/></symbol><symbol id="ic-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></symbol><symbol id="ic-send" viewBox="0 0 24 24"><path d="M21 3L3 10.5l6 2.5 2.5 6z"/><path d="M9 13l12-10"/></symbol><symbol id="ic-chart" viewBox="0 0 24 24"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></symbol><symbol id="ic-route" viewBox="0 0 24 24"><path d="M3 7h4l10 10h4M3 17h4l3-3M14 10l3-3h4"/><path d="M19 5l2 2-2 2M19 15l2 2-2 2"/></symbol><symbol id="ic-up" viewBox="0 0 24 24"><path d="M12 19V5M6 11l6-6 6 6"/></symbol><symbol id="ic-gear" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/></symbol><symbol id="ic-palette" viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 0 18c1.5 0 2-1 1.5-2-.6-1.2.2-2.5 1.6-2.5H17a4 4 0 0 0 4-4c0-5-4-9.5-9-9.5z"/><path d="M7.5 11h.01M10 7h.01M15 7.5h.01"/></symbol><symbol id="ic-key" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3M14 9l2 2"/></symbol><symbol id="ic-download" viewBox="0 0 24 24"><path d="M12 4v11M7 11l5 5 5-5M4 20h16"/></symbol><symbol id="ic-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></symbol><symbol id="ic-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></symbol><symbol id="ic-pulse" viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></symbol><symbol id="ic-logout" viewBox="0 0 24 24"><path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4M15 8l4 4-4 4M19 12H9"/></symbol><symbol id="ic-menu" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/></symbol><symbol id="ic-box" viewBox="0 0 24 24"><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M4 7.5L12 12l8-4.5M12 12v9"/></symbol><symbol id="ic-mask" viewBox="0 0 24 24"><path d="M4 6c5 2 11 2 16 0v6c0 5-3.5 8-8 8s-8-3-8-8z"/><path d="M8 11h.01M16 11h.01M9 15c2 1.3 4 1.3 6 0"/></symbol><symbol id="ic-pin" viewBox="0 0 24 24"><path d="M12 21s7-6 7-11a7 7 0 1 0-14 0c0 5 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/></symbol><symbol id="ic-refresh" viewBox="0 0 24 24"><path d="M20 11a8 8 0 0 0-14.5-3M4 5v4h4M4 13a8 8 0 0 0 14.5 3M20 19v-4h-4"/></symbol><symbol id="ic-rocket" viewBox="0 0 24 24"><path d="M5 15c-1 1-2 4-2 6 2 0 5-1 6-2M14 4c4-1 6-1 6-1s0 2-1 6l-6 6-5-5z"/><path d="M15 9h.01"/></symbol><symbol id="ic-log" viewBox="0 0 24 24"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/></symbol><symbol id="ic-android" viewBox="0 0 24 24"><path d="M6.5 10.5a5.5 5.5 0 0 1 11 0zM8.5 4.5l1.3 2M15.5 4.5l-1.3 2"/><path d="M9.8 8h.01M14.2 8h.01"/><path d="M6.5 12.5h11v5.5a2 2 0 0 1-2 2h-7a2 2 0 0 1-2-2zM3.5 13v4M20.5 13v4"/></symbol><symbol id="ic-apple" viewBox="0 0 24 24"><path d="M12 7.5c-1-1.6-3.5-1.5-4.8.1C5 10 5.6 14.2 7.6 17.1c.9 1.3 1.8 2.2 3 2.2.9 0 1.2-.5 1.9-.5s1 .5 1.9.5c1.2 0 2.1-1 3-2.3.6-.9 1-1.7 1.1-2-2.3-1-2.7-4.4-.4-5.6-1-1.3-2.6-1.5-3.6-1.2-.9.3-1.5.6-2.1.5zM12 6.5c0-1.2.9-2.3 2-2.5"/></symbol><symbol id="ic-windows" viewBox="0 0 24 24"><path d="M3 5.5l8-1.2v7H3zM12 4.1l9-1.4v8.6h-9zM3 12.7h8v7l-8-1.2zM12 12.7h9v8.6l-9-1.4z"/></symbol><symbol id="ic-monitor" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></symbol><symbol id="ic-phone" viewBox="0 0 24 24"><rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18h2"/></symbol><symbol id="ic-external" viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></symbol><symbol id="ic-check" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></symbol><symbol id="ic-layers" viewBox="0 0 24 24"><path d="M12 3l9 5-9 5-9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5"/></symbol><symbol id="ic-globe2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></symbol><symbol id="ic-logo" viewBox="0 0 899 584"><path fill="currentColor" fill-rule="evenodd" d="M566 52 571 246 581 257 581 150 578 52ZM333 52 320 52 318 257 328 246ZM544 28 545 87 551 195 553 203 554 222 561 232 558 28ZM4 556 172 556 173 558 152 580 415 580 393 557 355 556 367 463 374 391 410 343 427 327 449 314 469 325 493 348 525 391 544 556 506 557 484 580 747 580 726 558 727 556 895 556 801 460 621 270 608 86 607 52 586 52 593 270 810 531 809 533 771 533 630 347 576 279 550 249 580 296 720 531 719 533 706 533 705 557 694 557 692 555 644 460 553 271 543 241 536 188 527 44 527 28 542 26 527 4 509 12 508 24 506 28 393 28 390 12 373 4 355 28 341 28 338 231 345 221 345 209 348 193 354 88 355 28 373 28 364 177 356 240 346 271 272 426 207 555 205 557 195 557 194 533 180 533 179 530 269 382 321 293 350 248 322 280 269 347 128 533 90 533 89 531 306 270 313 52 292 52 293 55 278 270 102 456ZM566 368 569 372 642 553 642 557 604 557 602 555 572 410 565 371ZM333 368 334 371 328 405 297 555 295 557 257 557 256 555 327 379ZM414 290 424 299 399 325 379 342 378 341 383 320ZM486 289 497 302 517 321 520 338 519 342 475 299ZM449 283 463 295 450 308 436 296ZM392 272 405 283 387 303 386 297 390 273ZM508 271 511 280 514 302 513 304 494 283ZM433 267 443 278 430 292 419 281ZM467 266 480 280 469 291 455 277ZM449 241 462 255 462 258 450 270 436 256ZM496 238 505 248 506 256 486 275 473 261ZM403 238 426 261 413 275 393 256 396 246ZM474 215 484 224 488 230 471 247 469 247 457 233ZM426 215 443 233 429 247 427 247 412 231 417 223ZM448 192 451 192 464 206 450 222 435 207ZM391 99 508 99 510 101 510 116 513 136 518 212 520 223 520 245 450 174 397 226 380 245 378 244 389 105ZM497 51 507 52 509 80 508 86 495 85ZM472 51 483 52 486 76 485 86 469 85 470 53ZM443 51 457 52 460 82 459 86 440 85 441 58ZM417 51 428 52 430 86 413 85 415 57ZM393 51 403 52 403 86 390 85Z"/></symbol>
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
</defs></svg>
${globalThis.PPX_SPLASH || ""}
<a href="https://github.com/imatixofficel" target="_blank" rel="noopener" title="github.com/imatixofficel" style="position:fixed;right:14px;bottom:14px;z-index:900;width:34px;height:34px;display:flex;align-items:center;justify-content:center;border-radius:10px;background:var(--theme-surface,#111);border:1px solid var(--theme-border,#333);color:var(--theme-text-muted,#999)"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12.02c0 4.43 2.87 8.18 6.84 9.5.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.34-3.37-1.34-.46-1.16-1.11-1.47-1.11-1.47-.91-.62.07-.6.07-.6 1 .07 1.53 1.03 1.53 1.03.9 1.53 2.35 1.09 2.92.83.09-.65.35-1.09.64-1.34-2.22-.25-4.56-1.11-4.56-4.94 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.65 0 0 .84-.27 2.75 1.02a9.5 9.5 0 0 1 5 0c1.91-1.29 2.75-1.02 2.75-1.02.55 1.38.2 2.4.1 2.65.64.7 1.03 1.59 1.03 2.68 0 3.84-2.34 4.69-4.57 4.94.36.31.68.92.68 1.85v2.74c0 .27.18.58.69.48A10 10 0 0 0 22 12.02C22 6.48 17.52 2 12 2z"/></svg></a>
  ${options.content}

  <div id="toast" class="toast-msg">
    <span><svg class="ic"><use href="#ic-sparkle"/></svg> Copied to clipboard!</span>
  </div>

  <!-- Responsive QR Code Modal -->
  <div id="qrModal" class="modal-backdrop" onclick="closeQrModal(event)">
    <div class="modal-card">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
        <h3 id="qrModalTitle" style="font-size: 15px; font-family: 'Quicksand', sans-serif;">Subscription QR Code</h3>
        <button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('qrModal').classList.remove('show')"><svg class="ic"><use href="#ic-x"/></svg></button>
      </div>
      <div style="text-align: center; padding: 6px;">
        <img id="qrModalImg" src="" alt="QR Code" style="max-width: 200px; width: 100%; height: auto; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); margin: 0 auto; display: block;" />
        <p style="font-size: 11px; color: var(--theme-text-muted); margin-top: 10px; word-break: break-all; font-family: 'JetBrains Mono', monospace; max-height: 60px; overflow-y: auto;" id="qrModalUrl"></p>
      </div>
    </div>
  </div>

  <script>
    // Initialize RTL from localStorage
    (function initRtl() {
      const savedDir = localStorage.getItem('wd_direction') || 'ltr';
      document.getElementById('htmlRoot').setAttribute('dir', savedDir);
      updateRtlButtons(savedDir);
    })();

    function toggleRtl() {
      const html = document.getElementById('htmlRoot');
      const current = html.getAttribute('dir') || 'ltr';
      const next = current === 'rtl' ? 'ltr' : 'rtl';
      html.setAttribute('dir', next);
      localStorage.setItem('wd_direction', next);
      updateRtlButtons(next);
      showToast(next === 'rtl' ? 'RTL Layout Activated' : 'LTR Layout Activated');
    }

    function updateRtlButtons(dir) {
      const btns = document.querySelectorAll('.rtl-toggle-btn');
      btns.forEach(b => {
        b.textContent = dir === 'rtl' ? 'LTR \u21C4' : 'RTL \u21C4';
      });
    }

    function toggleSidebar() {
      const sidebar = document.getElementById('appSidebar');
      const backdrop = document.getElementById('drawerBackdrop');
      if (sidebar && backdrop) {
        const isOpen = sidebar.classList.toggle('open');
        backdrop.classList.toggle('show', isOpen);
      }
    }

    function closeSidebar() {
      const sidebar = document.getElementById('appSidebar');
      const backdrop = document.getElementById('drawerBackdrop');
      if (sidebar && backdrop) {
        sidebar.classList.remove('open');
        backdrop.classList.remove('show');
      }
    }

    function showQrModal(title, url) {
      const modal = document.getElementById('qrModal');
      const titleEl = document.getElementById('qrModalTitle');
      const imgEl = document.getElementById('qrModalImg');
      const urlEl = document.getElementById('qrModalUrl');
      if (titleEl) titleEl.textContent = title;
      if (urlEl) urlEl.textContent = url;
      if (imgEl) imgEl.src = 'data:image/svg+xml;utf8,' + encodeURIComponent(ppQr.svg(url, { border: 2 }));
      if (modal) modal.classList.add('show');
    }

    function closeQrModal(e) {
      if (e.target.id === 'qrModal') {
        document.getElementById('qrModal').classList.remove('show');
      }
    }

    function showToast(text) {
      const toast = document.getElementById('toast');
      if (text) {
        toast.innerHTML = '<span><svg class="ic"><use href="#ic-sparkle"/></svg> ' + text + '</span>';
      }
      toast.classList.add('show');
      setTimeout(() => {
        toast.classList.remove('show');
      }, 2400);
    }

    function copyToClipboard(text) {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(() => {
          showToast('Copied to clipboard!');
        }).catch(() => fallbackCopy(text));
      } else {
        fallbackCopy(text);
      }
    }

    function fallbackCopy(text) {
      const textArea = document.createElement("textarea");
      textArea.value = text;
      textArea.style.position = "fixed";
      textArea.style.opacity = "0";
      document.body.appendChild(textArea);
      textArea.focus();
      textArea.select();
      try {
        document.execCommand('copy');
        showToast('Copied to clipboard!');
      } catch (err) {
        alert('Failed to copy');
      }
      document.body.removeChild(textArea);
    }

    function setParsTheme(themeId) {
      if (!themeId) return;
      document.documentElement.setAttribute('data-theme', themeId);
      try {
        sessionStorage.setItem('parsproxy-current-session-theme', themeId);
        localStorage.setItem('parsproxy-last-login-theme', themeId);
        localStorage.setItem('parsproxy-current-session-theme', themeId);
      } catch (e) {}
      const sels = document.querySelectorAll('.theme-selector-dropdown');
      sels.forEach(s => {
        if (s.value !== themeId) s.value = themeId;
      });
      showToast('Theme updated: ' + themeId);
    }

    function randomizeParsTheme() {
      const themes = ['theme-1', 'theme-2', 'theme-3', 'theme-4'];
      const current = document.documentElement.getAttribute('data-theme') || 'theme-1';
      const candidates = themes.filter(function(t) { return t !== current; });
      const next = candidates[Math.floor(Math.random() * candidates.length)] || 'theme-1';
      setParsTheme(next);
    }

    window.addEventListener('keydown', function(e) {
      if (e.key === 'Escape') {
        closeSidebar();
        const qrModal = document.getElementById('qrModal');
        if (qrModal) qrModal.classList.remove('show');
      }
    });

    (function syncThemeUI() {
      const current = document.documentElement.getAttribute('data-theme') || 'theme-1';
      const sels = document.querySelectorAll('.theme-selector-dropdown');
      sels.forEach(s => {
        s.value = current;
      });
    })();
  </script>
<script>
(function(){
var FA={"Pars Proxy Setup": "راه‌اندازی پارس پروکسی", "Create administrator password to secure instance": "برای شروع، یک رمز برای مدیریت پنل بسازید", "First-Run Setup • v5.2.7": "نصب اولیه • v5.2.7", "Private KV Storage:": "ذخیره‌سازی خصوصی:", "Password is stored in your private KV (": "رمز شما فقط روی فضای ذخیره‌ی خودتان می‌ماند (", "Create Password": "رمز عبور", "Confirm Password": "تکرار رمز عبور", "Complete Setup & Unlock": "ثبت رمز و ورود", "Pars Proxy Panel • Encrypted DNS & Proxy Dashboard": "پنل پارس پروکسی • مدیریت پروکسی و DNS امن", "Copied to clipboard!": "کپی شد!", "Subscription QR Code": "کد QR اشتراک", "@At least 8 characters": "حداقل ۸ کاراکتر", "@Repeat password exactly": "رمز را دقیقاً تکرار کنید", "Secure • Fast • Private": "امن • سریع • خصوصی", "Panel": "پنل", "Dashboard": "داشبورد", "WARP": "WARP", "Subscriptions": "اشتراک‌ها", "Protocols": "پروتکل‌ها", "DNS Settings": "تنظیمات DNS", "Routing & Chain": "مسیریابی و زنجیره", "Settings": "تنظیمات", "Security Log": "گزارش امنیتی", "Diagnostics": "ابزارها", "Test DoH": "تست DoH", "API Health": "سلامت API", "Live": "فعال", "Community": "ارتباط با ما", "Telegram": "تلگرام", "News": "پشتیبانی", "System Online": "همه‌چیز روشن است", "Tunnel engine running": "سرویس در حال اجراست", "Active": "فعال", "Log out": "خروج", "Logins, blocked attempts, password and setting changes": "ورودها، تلاش‌های مسدودشده، تغییر رمز و تنظیمات", "● Sockets Engine Online": "● سرویس آنلاین است", "Welcome to Pars Proxy Panel! Administrator password configured successfully.": "به پنل پارس پروکسی خوش آمدید! رمز مدیر با موفقیت تنظیم شد.", "Cloudflare Sockets Dual-Protocol Proxy": "پروکسی VLESS و Trojan", "Multiplexed WebSocket inbound tunneling VLESS & Trojan over Cloudflare Edge": "تونل VLESS و Trojan روی WebSocket", "Warp Idle": "WARP خاموش", "Chain Off": "زنجیره خاموش", "Fragment OFF": "فرگمنت خاموش", "Primary Tunnel Endpoint (WSS)": "آدرس اصلی اتصال", "Copy Endpoint": "کپی آدرس", "VLESS UUID:": "UUID:", "Trojan Pass:": "رمز Trojan:", "Clean IP:": "آی‌پی تمیز:", "(Default Domain)": "(دامنه‌ی خودِ سرویس)", "Routing Preset:": "مسیریابی:", "off": "خاموش", "WARP Engine": "موتور WARP", "Configure Keys": "تنظیم کلیدها", "Copy VLESS": "کپی VLESS", "Copy Clash": "کپی Clash", "Copy Sing-box": "کپی Sing-box", "DoH Resolver": "حل‌کننده‌ی DoH", "Real-time DNS & RTT": "DNS و تأخیر لحظه‌ای", "UUID & Clean IP": "UUID و آی‌پی تمیز", "Live DoH Resolver": "تست سریع DoH", "Query upstream DNS latency & resolve domains directly from Cloudflare edge.": "تأخیر DNS بالادست را بسنجید و دامنه‌ها را مستقیم از لبه‌ی Cloudflare حل کنید.", "Resolve": "بررسی", "Client Testing Notice": "یک نکته درباره‌ی تست اتصال", "v2rayN latency ping delay can show -1:": "اگر v2rayN پینگ ‎-1 نشان داد نگران نباشید:", "GUI clients attempt synthetic ICMP/TCP probes that Cloudflare Workers terminate. Always verify real traffic by opening websites or streaming video through the proxy.": "برنامه‌های گرافیکی برای تست پینگ از روش‌هایی استفاده می‌کنند که روی این سرویس جواب نمی‌دهد. برای اطمینان، با اتصال روشن یک سایت باز کنید یا ویدیو پخش کنید.", "Upstream DoH Gateway:": "درگاه DoH بالادست:", "Live Client Subscription Profiles": "اشتراک‌های آماده", "● All Feeds Active": "● همه‌ی اشتراک‌ها فعال‌اند", "Service": "سرویس", "Recommended Client": "کلاینت پیشنهادی", "Status / Features": "وضعیت / ویژگی‌ها", "Action": "عملیات", "VLESS Share Link": "لینک اشتراک VLESS", "Standard WS": "WS استاندارد", "Copy": "کپی", "Trojan Share Link": "لینک اشتراک Trojan", "Outbounds & Detour": "خروجی‌ها و Detour", "Not Set": "تنظیم نشده", "Private DoH Gateway": "درگاه خصوصی DoH", "Any Browser / Client": "هر مرورگر / کلاینت", "Cloudflare WARP & AmneziaWG Engine": "موتور Cloudflare WARP و AmneziaWG", "Register a genuine Cloudflare WARP device account, retrieve WireGuard X25519 keypair, client IPv4, IPv6, and reserved bytes.": "یک حساب دستگاه واقعی Cloudflare WARP بسازید و کلید X25519 وایرگارد، آی‌پی‌های IPv4/IPv6 و بایت‌های رزرو را دریافت کنید.", "Status:": "وضعیت:", "No keys configured yet": "هنوز کلیدی تنظیم نشده", "Generate WARP Account": "ساخت حساب WARP", "WireGuard Core Configuration": "پیکربندی هسته‌ی WireGuard", "Standard WireGuard client configuration parameters for Warp.": "پارامترهای استاندارد کلاینت WireGuard برای وارپ.", "Warp Private Key": "کلید خصوصی وارپ", "Warp Peer Public Key": "کلید عمومی همتای وارپ", "Client IPv6 Address": "آدرس IPv6 کلاینت", "Reserved Bytes [a,b,c]": "بایت‌های رزرو [a,b,c]", "Download .conf": "دانلود .conf", "Copy URL": "کپی آدرس", "AmneziaWG Obfuscation & Noise": "مبهم‌سازی و نویز AmneziaWG", "Enable Pro": "فعال‌سازی حالت پرو", "Injects AmneziaWG junk packets and custom packet headers to bypass Deep Packet Inspection (DPI).": "بسته‌های زائد AmneziaWG و هدرهای سفارشی را تزریق می‌کند تا از بازرسی عمیق بسته (DPI) عبور کند.", "Version": "نسخه", "Download AWG": "دانلود AWG", "Copy AWG": "کپی AWG", "Save WARP & Noise Configuration to KV": "ذخیره‌ی تنظیمات WARP", "Live Subscription Links & Client Feeds": "لینک‌های اشتراک زنده و فید کلاینت‌ها", "Token-gated client configurations with active proxy routes and fragment parameters.": "پیکربندی کلاینت‌ها با توکن، مسیرهای فعال پروکسی و پارامترهای فرگمنت.", "All configured protocols — Sing-box 1.14+": "همه‌ی پروتکل‌های تنظیم‌شده — Sing-box 1.14+", "VLESS, Trojan and configured WARP, plus provisioned ShadowTLS, Shadowsocks, Hysteria2, TUIC and AnyTLS in one profile. OpenVPN and AmneziaWG use their separate client downloads below.": "VLESS، Trojan و WARP تنظیم‌شده، به‌علاوه‌ی ShadowTLS، Shadowsocks، Hysteria2، TUIC و AnyTLS در یک پروفایل. OpenVPN و AmneziaWG دانلود جداگانه‌ی خودشان را در پایین دارند.", "Copy all-protocol profile": "کپی پروفایل همه‌ی پروتکل‌ها", "VLESS + Trojan + Shadowsocks — combined subscription": "VLESS + Trojan + Shadowsocks — اشتراک ترکیبی", "Use this link for all three panel protocols. Shadowsocks uses WebSocket/TLS with v2ray-plugin support.": "این لینک را برای هر سه پروتکل پنل استفاده کنید. Shadowsocks با WebSocket/TLS و پشتیبانی v2ray-plugin کار می‌کند.", "Copy combined subscription": "کپی اشتراک ترکیبی", "VLESS Direct Feed": "فید مستقیم VLESS", "QR": "QR", "Preview": "پیش‌نمایش", "Trojan Direct Feed": "فید مستقیم Trojan", "Clash.Meta / Mihomo (YAML)": "Clash.Meta / Mihomo (YAML)", "Sing-box 1.14+ Config (JSON)": "پیکربندی Sing-box 1.14+ (JSON)", "Sing-box Client": "کلاینت Sing-box", "Xray Client Configuration (JSON)": "پیکربندی کلاینت Xray (JSON)", "Native connections": "اتصال‌های نیتیو", "ShadowTLS, Shadowsocks, Hysteria2, TUIC and AnyTLS require the native server deployment. Downloads return a configuration error until provisioned.": "ShadowTLS، Shadowsocks، Hysteria2، TUIC و AnyTLS به استقرار سرور نیتیو نیاز دارند. تا زمان راه‌اندازی، دانلود خطای پیکربندی برمی‌گرداند.", "Download native Sing-box connections": "دانلود اتصال‌های نیتیو Sing-box", "OpenVPN Client Profile (.ovpn)": "پروفایل کلاینت OpenVPN (‎.ovpn)", "Native OpenVPN server required": "سرور نیتیو OpenVPN لازم است", "Download .ovpn": "دانلود .ovpn", "Copy Link": "کپی لینک", "Shadowsocks (SS) Feed": "فید Shadowsocks (SS)", "WebSocket/TLS · TCP": "WebSocket/TLS · TCP", "Private DNS-over-HTTPS Endpoint": "آدرس خصوصی DNS-over-HTTPS", "Test": "تست", "Inbound Transport & Credentials": "ترنسپورت ورودی و اعتبارنامه‌ها", "WebSocket proxy credentials for VLESS and Trojan client authentications.": "اعتبارنامه‌های پروکسی WebSocket برای احراز هویت کلاینت‌های VLESS و Trojan.", "VLESS User UUID": "UUID کاربر VLESS", "Gen": "تولید", "Trojan Client Password": "رمز کلاینت Trojan", "WebSocket Proxy Path": "مسیر پروکسی WebSocket", "Your tunnel path (legacy /bk-ws and /wd-ws are also accepted).": "مسیر تونل شما (مسیرهای قدیمی /bk-ws و /wd-ws هم پذیرفته می‌شوند).", "Subscription Token": "توکن اشتراک", "Network & Preferred Addresses": "شبکه و آدرس‌های ترجیحی", "Clean CDN IPs for fronting and local area network sharing configurations.": "آی‌پی‌های تمیز CDN برای فرانتینگ و اشتراک‌گذاری در شبکه‌ی محلی.", "Clean IP / Preferred Address (Optional)": "آی‌پی تمیز / آدرس ترجیحی (اختیاری)", "Default": "پیش‌فرض", "Relay for Cloudflare-hosted Sites (ProxyIP)": "رله برای سایت‌های پشت Cloudflare (ProxyIP)", "Workers cannot open sockets to Cloudflare IPs, so sites behind Cloudflare CDN fail on a direct dial. When that happens the Worker retries through this non-Cloudflare relay. Port defaults to the target port. Ignored while an upstream chain is enabled.": "Workerها نمی‌توانند به آی‌پی‌های Cloudflare سوکت باز کنند، پس سایت‌های پشت CDN در اتصال مستقیم شکست می‌خورند. در این حالت Worker از طریق این رله‌ی غیر Cloudflare دوباره تلاش می‌کند. پورت پیش‌فرض همان پورت مقصد است. وقتی زنجیره‌ی بالادست فعال باشد نادیده گرفته می‌شود.", "NAT64 Prefixes (used when no relay is set)": "پیشوندهای NAT64 (وقتی رله تنظیم نشده)", "With no relay, Cloudflare-hosted sites are reached through a public NAT64 gateway: the site's IPv4 is embedded in one of these IPv6 prefixes. Works out of the box; replace the list if these gateways stop answering. Clear it to disable.": "بدون رله، سایت‌های پشت Cloudflare از طریق یک درگاه عمومی NAT64 باز می‌شوند: IPv4 سایت داخل یکی از این پیشوندهای IPv6 قرار می‌گیرد. بدون تنظیم کار می‌کند؛ اگر این درگاه‌ها پاسخ ندادند فهرست را عوض کنید. برای غیرفعال‌سازی خالی بگذارید.", "Underlying DoH Upstream URL": "آدرس DoH بالادست", "Allow LAN Sharing": "اجازه‌ی اشتراک در شبکه‌ی محلی", "Listen on 0.0.0.0 to allow devices on your local network to route through this client.": "روی 0.0.0.0 گوش بده تا دستگاه‌های شبکه‌ی محلی از طریق این کلاینت عبور کنند.", "Domain Fronting & SNI Camouflage": "دامین‌فرانتینگ و استتار SNI", "Decouple TLS SNI from HTTP Host header to bypass deep packet inspection filters.": "SNI در TLS را از هدر Host جدا می‌کند تا فیلترهای بازرسی عمیق بسته دور زده شوند.", "Enable Domain Fronting": "فعال‌سازی دامین‌فرانتینگ", "Generate fronted nodes in subscriptions with camouflage SNI.": "نودهای فرانت‌شده با SNI استتاری در اشتراک‌ها ساخته می‌شوند.", "Camouflage Fronting SNI": "SNI استتاری فرانتینگ", "Target Worker Host Header (Optional)": "هدر Host مقصد ورکر (اختیاری)", "Static Clean IP Pool": "مجموعه‌ی آی‌پی تمیز ثابت", "Configured static IPs will generate separate dedicated node entries in subscriptions.": "آی‌پی‌های ثابت تنظیم‌شده در اشتراک‌ها نودهای مجزا می‌سازند.", "Static / Anycast IP List (Comma or space separated)": "فهرست آی‌پی ثابت / Anycast (جداشده با کاما یا فاصله)", "Each IP will be added as a distinct selectable node in Clash, Sing-box, and VLESS subscriptions.": "هر آی‌پی در اشتراک‌های Clash، Sing-box و VLESS به‌صورت نود جداگانه و قابل انتخاب اضافه می‌شود.", "Shadowsocks over WebSocket/TLS": "Shadowsocks روی WebSocket/TLS", "Included alongside VLESS and Trojan in combined feeds. Requires v2ray-plugin in URI clients; Xray JSON and Sing-box exports configure the transport.": "در فیدهای ترکیبی کنار VLESS و Trojan قرار می‌گیرد. در کلاینت‌های URI به v2ray-plugin نیاز دارد؛ خروجی Xray JSON و Sing-box ترنسپورت را خودشان تنظیم می‌کنند.", "Enable Shadowsocks": "فعال‌سازی Shadowsocks", "Cipher": "رمزنگاری", "Password": "رمز عبور", "Native protocol servers": "سرورهای پروتکل نیتیو", "Shadowsocks, ShadowTLS, AnyTLS, Hysteria2, TUIC and OpenVPN use the native deployment. Manage their credentials in that deployment and download client profiles from Subscriptions.": "Shadowsocks، ShadowTLS، AnyTLS، Hysteria2، TUIC و OpenVPN از استقرار نیتیو استفاده می‌کنند. اعتبارنامه‌هایشان را همان‌جا مدیریت کنید و پروفایل کلاینت را از بخش اشتراک‌ها بگیرید.", "Open native subscriptions": "باز کردن اشتراک‌های نیتیو", "Experimental HTTP streaming & client TLS": "استریم HTTP آزمایشی و TLS کلاینت", "Raw VLESS/Trojan HTTP streaming is experimental and is not Xray split-HTTP. Use WebSocket subscriptions for client compatibility.": "استریم HTTP خام VLESS/Trojan آزمایشی است و همان split-HTTP ایکس‌ری نیست. برای سازگاری کلاینت از اشتراک‌های WebSocket استفاده کنید.", "Enable experimental HTTP streaming": "فعال‌سازی استریم HTTP آزمایشی", "HTTP/2 & HTTP/3 streaming chunked body proxying.": "پروکسی بدنه‌ی تکه‌تکه‌ی استریم HTTP/2 و HTTP/3.", "HTTP Streaming Endpoint Path": "مسیر آدرس استریم HTTP", "TLS Client Fingerprint": "اثر انگشت TLS کلاینت", "Chrome (Default - Highest Compatibility)": "Chrome (پیش‌فرض - بیشترین سازگاری)", "Safari / iOS": "Safari / iOS", "Randomized Chameleon": "تصادفی (آفتاب‌پرست)", "TLS ALPN Negotiation": "مذاکره‌ی ALPN در TLS", "Save Protocol & Inbound Settings to KV": "ذخیره‌ی تنظیمات پروتکل", "Client DNS & site routing": "DNS کلاینت و مسیریابی سایت‌ها", "Applies to full Mihomo/Clash, Sing-box and Xray JSON subscriptions. Individual VLESS/Trojan/SS links cannot carry these settings; native-only profiles use their own DNS settings. Fake IP needs TUN or client DNS interception. It preserves domain names for routing, but does not change the country or reputation of your exit IP.": "روی اشتراک‌های کامل Mihomo/Clash، Sing-box و Xray JSON اعمال می‌شود. لینک‌های تکی VLESS/Trojan/SS این تنظیمات را حمل نمی‌کنند. Fake IP به TUN یا رهگیری DNS کلاینت نیاز دارد؛ نام دامنه را برای مسیریابی حفظ می‌کند ولی کشور و اعتبار آی‌پی خروجی شما را تغییر نمی‌دهد.", "Xray exposes DNS at 127.0.0.1:1053. Enable VPN/TUN in your Xray client app. For h3 resolver URLs, Xray uses HTTPS over TCP at the same endpoint, which must support ordinary DoH. QUIC DNS connects directly; TLS DNS uses a verified TLS connection.": "Xray سرویس DNS را روی 127.0.0.1:1053 ارائه می‌دهد. در برنامه‌ی Xray حالت VPN/TUN را فعال کنید. برای آدرس‌های h3، Xray از HTTPS روی TCP در همان آدرس استفاده می‌کند که باید DoH معمولی را پشتیبانی کند. DNS مبتنی بر QUIC مستقیم وصل می‌شود و TLS DNS از اتصال TLS تأییدشده استفاده می‌کند.", "DNS answer mode": "حالت پاسخ DNS", "Real IP": "آی‌پی واقعی", "Fake IP (Fake DNS)": "آی‌پی جعلی (Fake DNS)", "Client DNS resolver": "حل‌کننده‌ی DNS کلاینت", "Use panel, https://1.1.1.1/dns-query, tls://1.1.1.1, tcp://1.1.1.1, udp://1.1.1.1, quic://dns.adguard-dns.com or h3://dns.google/dns-query. The resolver must support the selected transport.": "از panel، https://1.1.1.1/dns-query، tls://1.1.1.1، tcp://1.1.1.1، udp://1.1.1.1، quic://dns.adguard-dns.com یا h3://dns.google/dns-query استفاده کنید. حل‌کننده باید ترنسپورت انتخابی را پشتیبانی کند.", "DNS connection route": "مسیر اتصال DNS", "Direct from device": "مستقیم از دستگاه", "Through selected proxy (HTTPS / TLS / TCP)": "از طریق پروکسی انتخابی (HTTPS / TLS / TCP)", "Bootstrap DNS IP": "آی‌پی DNS اولیه (Bootstrap)", "Resolves proxy and resolver hostnames directly to avoid DNS loops. Use an address reachable from your device.": "نام‌های پروکسی و حل‌کننده را مستقیم حل می‌کند تا حلقه‌ی DNS پیش نیاید. آدرسی را بدهید که از دستگاه شما در دسترس باشد.", "Enable IPv6 DNS answers": "فعال‌سازی پاسخ‌های IPv6 در DNS", "Enable TUN for Mihomo/Sing-box (requires client VPN/admin permission)": "فعال‌سازی TUN برای Mihomo/Sing-box (نیازمند مجوز VPN/ادمین در کلاینت)", "Reject UDP port 443 to encourage HTTPS over TCP": "رد کردن پورت UDP 443 برای تشویق HTTPS روی TCP", "Fake IP exclusions": "استثناهای Fake IP", "Domain suffixes, one per line. These receive real addresses.": "پسوند دامنه‌ها، هر کدام در یک خط. این‌ها آدرس واقعی می‌گیرند.", "Domains using a separate resolver": "دامنه‌هایی با حل‌کننده‌ی جداگانه", "Domain suffixes, one per line. Overrides Fake IP for these domains. Useful with a trusted Smart DNS service; access depends on that service.": "پسوند دامنه‌ها، هر کدام در یک خط. Fake IP را برای این دامنه‌ها لغو می‌کند. با سرویس Smart DNS مطمئن کاربرد دارد؛ دسترسی به همان سرویس بستگی دارد.", "Resolver for those domains": "حل‌کننده برای آن دامنه‌ها", "Same URL formats as the main resolver. Uses the DNS connection route selected above.": "همان قالب‌های آدرس حل‌کننده‌ی اصلی. از مسیر اتصال DNS انتخاب‌شده در بالا استفاده می‌کند.", "Always send these domains through the selected proxy": "این دامنه‌ها همیشه از پروکسی انتخابی عبور کنند", "Domain suffixes, one per line, applied before country bypass rules. For Google services you can include google.com, googleapis.com and gstatic.com. Choose a working proxy in your client; selecting DIRECT still connects directly.": "پسوند دامنه‌ها، هر کدام در یک خط، پیش از قوانین عبور مستقیم کشورها اعمال می‌شود. برای سرویس‌های گوگل می‌توانید google.com، googleapis.com و gstatic.com را بگذارید. در کلاینت یک پروکسی سالم انتخاب کنید؛ با انتخاب DIRECT همچنان مستقیم وصل می‌شود.", "Panel gateway fallback resolvers": "حل‌کننده‌های جایگزین درگاه پنل", "Optional HTTPS DoH URLs, one per line (maximum three). The panel retries these in order if its primary upstream times out, fails to connect or returns an HTTP error. Queries may be sent to these providers. Applies to /dns-query and /dns-json.": "آدرس‌های اختیاری HTTPS DoH، هر کدام در یک خط (حداکثر سه تا). اگر بالادست اصلی پنل تایم‌اوت شود، وصل نشود یا خطای HTTP بدهد، پنل به ترتیب این‌ها را امتحان می‌کند. ممکن است پرس‌وجوها به این ارائه‌دهنده‌ها فرستاده شود. روی /dns-query و /dns-json اعمال می‌شود.", "For IP-based regional blocks, configure a tested external exit under Routing & Chain. The panel gateway below accepts HTTPS DoH upstreams; other DNS transports run in your client. Browser-specific Secure DNS may bypass client DNS policies.": "برای محدودیت‌های منطقه‌ای مبتنی بر آی‌پی، یک خروجی خارجی تست‌شده را در «مسیریابی و زنجیره» تنظیم کنید. درگاه پنل در پایین فقط DoH روی HTTPS می‌پذیرد؛ بقیه‌ی ترنسپورت‌های DNS در کلاینت شما اجرا می‌شوند. DNS امن مرورگر ممکن است سیاست‌های DNS کلاینت را دور بزند.", "Save client DNS & routing": "ذخیره‌ی DNS کلاینت و مسیریابی", "Upstream DoH Provider & Custom DNS Server": "ارائه‌دهنده‌ی DoH بالادست و سرور DNS سفارشی", "Select primary upstream DNS-over-HTTPS resolver or configure an arbitrary private DoH / DNS endpoint.": "حل‌کننده‌ی اصلی DNS-over-HTTPS را انتخاب کنید یا یک آدرس خصوصی DoH / DNS دلخواه تنظیم کنید.", "Custom DoH / DNS Upstream URL (Optional)": "آدرس DoH / DNS بالادست سفارشی (اختیاری)", "Overrides the primary upstream for /dns-query and /dns-json. Client subscriptions use it when their resolver is set to panel.": "بالادست اصلی را برای /dns-query و /dns-json لغو می‌کند. اشتراک‌های کلاینت وقتی حل‌کننده‌شان panel باشد از آن استفاده می‌کنند.", "Primary Upstream DoH URL": "آدرس DoH بالادست اصلی", "Cloudflare (Default)": "Cloudflare (پیش‌فرض)", "AdGuard (AdBlock)": "AdGuard (مسدودکننده‌ی تبلیغ)", "Quad9 (Security)": "Quad9 (امنیت)", "Mullvad (Privacy)": "Mullvad (حریم خصوصی)", "Save DNS Provider to KV": "ذخیره‌ی تنظیمات DNS", "Live DoH Query Tester": "تستر زنده‌ی پرس‌وجوی DoH", "Direct RFC 8484 round-trip latency & record verification tool.": "ابزار سنجش تأخیر رفت‌وبرگشت RFC 8484 و بررسی رکوردها.", "Enter a domain and click Resolve to benchmark upstream DNS latency.": "یک دامنه وارد کنید و «حل کن» را بزنید تا تأخیر DNS بالادست سنجیده شود.", "Subscription Routing Presets": "پیش‌تنظیم‌های مسیریابی اشتراک", "Injected into Clash.Meta, Sing-box, and Xray subscription configs.": "داخل پیکربندی اشتراک Clash.Meta، Sing-box و Xray تزریق می‌شود.", "Active Preset": "پیش‌تنظیم فعال", "Off (Default • Route all traffic via Proxy)": "خاموش (پیش‌فرض • همه‌ی ترافیک از پروکسی)", "Bypass Iran (GEOIP/Geosite IR & .ir direct)": "عبور مستقیم ایران (GEOIP/Geosite IR و ‎.ir)", "Bypass Russia (GEOIP/Geosite RU & .ru/.su/.рф direct)": "عبور مستقیم روسیه (GEOIP/Geosite RU و ‎.ru/.su/.рф)", "Bypass Iran + Russia": "عبور مستقیم ایران + روسیه", "Bypass China (GEOIP/Geosite CN & .cn direct)": "عبور مستقیم چین (GEOIP/Geosite CN و ‎.cn)", "Block Ads & Malicious Trackers": "مسدودسازی تبلیغات و ردیاب‌های مخرب", "Client-Side TLS Fragmentation": "فرگمنت TLS سمت کلاینت", "Enable": "فعال‌سازی", "Splits ClientHello TLS packets for DPI evasion in v2rayN and Nekobox.": "بسته‌های ClientHello در TLS را برای دور زدن DPI در v2rayN و Nekobox تکه‌تکه می‌کند.", "Packets": "بسته‌ها", "Length": "طول", "Interval ms": "فاصله (میلی‌ثانیه)", "Firewall Bypass (Client TLS)": "عبور از فایروال (TLS کلاینت)", "Applied to VLESS/Trojan share links and Xray JSON. Pick your firewall, not your SIM: some MCI SIMs sit behind the Irancell firewall and vice versa. A preset only fills the fields below; change any of them, then save. For several addresses use the Static IP Pool. F&F needs Xray-core 26.9 or newer (older cores reject the mask), and a final mask replaces the fragment settings above. In the client app keep ALPN at http/1.1: offering h2 breaks WebSocket through Cloudflare.": "روی لینک‌های VLESS/Trojan و Xray JSON اعمال می‌شود. فایروال را انتخاب کنید، نه سیم‌کارت را: بعضی سیم‌کارت‌های همراه اول پشت فایروال ایرانسل هستند و برعکس. پیش‌تنظیم فقط فیلدهای زیر را پر می‌کند؛ هرکدام را می‌توانید تغییر دهید و ذخیره کنید. برای چند آدرس از «مجموعه‌ی آی‌پی ثابت» استفاده کنید. F&F به Xray-core نسخه‌ی 26.9 یا بالاتر نیاز دارد و final mask جایگزین تنظیمات فرگمنت بالا می‌شود. در برنامه‌ی کلاینت ALPN را روی http/1.1 نگه دارید: h2 باعث خراب شدن WebSocket روی Cloudflare می‌شود.", "Preset": "پیش‌تنظیم", "Custom (current values)": "سفارشی (مقادیر فعلی)", "Default (Chrome, no tricks)": "پیش‌فرض (Chrome، بدون ترفند)", "MCI (Hamrah-e Aval): ECH (188.114.97.6)": "همراه اول: ECH (188.114.97.6)", "MCI: IPv6 (domain not filtered) (2a06:98c1:3121::7)": "همراه اول: IPv6 (دامنه فیلتر نیست) (2a06:98c1:3121::7)", "MCI: IPv6 + F&F (domain filtered) (2a06:98c1:3121::7)": "همراه اول: IPv6 + F&F (دامنه فیلتر است) (2a06:98c1:3121::7)", "Irancell: F&F (188.114.97.6)": "ایرانسل: F&F (188.114.97.6)", "Address (Clean IP)": "آدرس (آی‌پی تمیز)", "Fingerprint": "اثر انگشت", "The client fetches Cloudflare's ECH key from this DNS server first. If ECH will not connect, try another one: 1.1.1.1 port 53 is blocked on some networks.": "کلاینت ابتدا کلید ECH کلودفلر را از این سرور DNS می‌گیرد. اگر ECH وصل نشد یکی دیگر را امتحان کنید: پورت 53 سرور 1.1.1.1 در بعضی شبکه‌ها مسدود است.", "Dual-Layer Chain Proxy": "پروکسی زنجیره‌ای دولایه", "Enable Chain": "فعال‌سازی زنجیره", "Worker forwards site traffic through your external HTTP/SOCKS5 exit. Test that the exit can access your target sites. Client subscriptions connect to the Worker normally; upstream credentials stay on the server.": "Worker ترافیک سایت‌ها را از طریق خروجی HTTP/SOCKS5 خارجی شما عبور می‌دهد. مطمئن شوید این خروجی به سایت‌های هدف دسترسی دارد. اشتراک‌های کلاینت عادی به Worker وصل می‌شوند و اعتبارنامه‌های بالادست روی سرور می‌مانند.", "Type": "نوع", "Upstream Address": "آدرس بالادست", "Port": "پورت", "Auth (Optional)": "احراز هویت (اختیاری)", "Security": "امنیت", "None": "هیچ", "TLS (HTTPS proxy / SOCKS over TLS)": "TLS (پروکسی HTTPS / SOCKS روی TLS)", "Saving with the chain enabled runs a live test through the upstream and reports the result. While enabled, proxy traffic never falls back to a direct connection.": "ذخیره با زنجیره‌ی فعال، یک تست زنده از طریق بالادست انجام می‌دهد و نتیجه را اعلام می‌کند. تا وقتی فعال است، ترافیک پروکسی هرگز به اتصال مستقیم برنمی‌گردد.", "Save Routing & Chain Rules to KV": "ذخیره‌ی مسیریابی و زنجیره", "Failed logins (24h)": "ورودهای ناموفق (۲۴ ساعت)", "Blocked attempts (24h)": "تلاش‌های مسدودشده (۲۴ ساعت)", "Successful logins (24h)": "ورودهای موفق (۲۴ ساعت)", "Unique IPs (24h)": "آی‌پی‌های یکتا (۲۴ ساعت)", "Security events": "رویدادهای امنیتی", "Logins, password changes, setting changes, update actions and unauthorized subscription access. After 5 wrong passwords from one IP, login is blocked for 15 minutes. Kept in KV (latest 300 events).": "ورودها، تغییر رمز، تغییر تنظیمات، عملیات به‌روزرسانی و دسترسی غیرمجاز به اشتراک. پس از ۵ رمز اشتباه از یک آی‌پی، ورود ۱۵ دقیقه مسدود می‌شود. در KV نگه‌داری می‌شود (آخرین ۳۰۰ رویداد).", "All levels": "همه‌ی سطوح", "Info": "اطلاع", "Warning": "هشدار", "Critical": "بحرانی", "Refresh": "بازخوانی", "Export CSV": "خروجی CSV", "Clear": "پاک کردن", "Time": "زمان", "Level": "سطح", "Event": "رویداد", "IP": "آی‌پی", "Details": "جزئیات", "Change Administrator Password": "تغییر رمز مدیر", "Updates your master dashboard password stored securely in Cloudflare KV.": "رمز ورود به پنل را عوض می‌کند.", "Current Password": "رمز فعلی", "New Password": "رمز جدید", "Confirm New Password": "تکرار رمز جدید", "Update Password in KV": "تغییر رمز", "Node Share (Peer Sync)": "اشتراک نود (همگام‌سازی همتا)", "Safely exchange routing, DoH, and chain settings with other Pars Proxy instances.": "تنظیمات مسیریابی، DoH و زنجیره را با نمونه‌های دیگر پارس پروکسی امن مبادله کنید.", "Node Share Secret Token": "توکن محرمانه‌ی اشتراک نود", "Regen": "بازتولید", "Import Pars Proxy JSON Configuration": "وارد کردن پیکربندی JSON پارس پروکسی", "Merge Configuration into KV": "ادغام تنظیمات", "Panel Update": "به‌روزرسانی پنل", "Installed": "نصب‌شده", "• Latest": "• آخرین", "unknown": "نامشخص", "Worker name": "نام ورکر", "Cloudflare API token": "توکن API کلودفلر", "Create the token at": "توکن را بسازید در", "with the “Edit Cloudflare Workers” template. It is used for this update only and never stored. Set it as the": "با قالب «Edit Cloudflare Workers». فقط برای همین به‌روزرسانی استفاده می‌شود و ذخیره نمی‌شود. برای رد کردن این فیلد آن را به‌عنوان", "secret to skip this field. Your KV data, secrets and settings are kept.": "سکرت تنظیم کنید. داده‌ها، سکرت‌ها و تنظیمات KV شما حفظ می‌شود.", "Check for updates": "بررسی به‌روزرسانی", "Could not check for updates: fetch failed": "بررسی به‌روزرسانی ممکن نشد: دریافت ناموفق بود", "Release notes": "یادداشت‌های انتشار", "Aesthetic Themes & Wallpaper Engine": "تم و تصویر زمینه", "10 dynamically coordinated visual atmospheres with adaptive light and dark glass surfaces.": "چهار تم تیره با تصویر زمینه‌ی متفاوت؛ هر کدام را که دوست دارید انتخاب کنید.", "Randomize Theme": "تم تصادفی", "@Randomize Theme": "تم تصادفی", "@Panel version and updates": "نسخه و به‌روزرسانی پنل", "@e.g. google.com": "مثلاً google.com", "@WireGuard private key": "کلید خصوصی WireGuard", "@e.g. 104.16.1.1 (leave empty for worker default)": "مثلاً 104.16.1.1 (برای پیش‌فرض ورکر خالی بگذارید)", "@e.g. proxyip.example.com or 1.2.3.4:443": "مثلاً proxyip.example.com یا 1.2.3.4:443", "@Leave empty for current host: 127.0.0.1:8787": "برای هاست فعلی خالی بگذارید", "@empty = worker domain": "خالی = دامنه‌ی ورکر", "@empty = off": "خالی = خاموش", "@empty = client default": "خالی = پیش‌فرض کلاینت", "@Current password": "رمز فعلی", "@Min 8 characters": "حداقل ۸ کاراکتر", "@Repeat new password": "تکرار رمز جدید", "@Paste {\\"settings\\": {...}} exported from another Pars Proxy node": "JSON خروجی‌گرفته‌شده از نود دیگر پارس پروکسی را اینجا بچسبانید", "@my-panel-worker": "نام-ورکر-پنل", "@Edit Cloudflare Workers token": "توکن Edit Cloudflare Workers", "@Refresh": "بازخوانی", "Pars Proxy Panel": "پنل پارس پروکسی", "Welcome back, Master! Please enter your key": "خوش آمدید! رمز پنل را وارد کنید", "v5.2.7 Ethereal Cloud": "نسخه‌ی v5.2.7", "Panel Password": "رمز پنل", "Security code": "کد امنیتی", "Unlock Pars Proxy": "ورود به پنل", "Incorrect password! Please try again with love": "رمز اشتباه است. دوباره امتحان کنید.", "Incorrect password! Please try again with love ": "رمز اشتباه است. دوباره امتحان کنید.", "Captcha code is incorrect. Please try again.": "کد تصویر درست نبود. دوباره امتحان کنید.", "Too many failed attempts. Try again in 15 minutes.": "تعداد تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.", "Current password was incorrect.": "رمز فعلی اشتباه است.", "Password updated successfully in KV storage!": "رمز با موفقیت در KV به‌روزرسانی شد!", "New Node Share token generated!": "توکن جدید اشتراک نود ساخته شد!", "Login successful": "ورود موفق", "Failed login": "ورود ناموفق", "Login blocked": "ورود مسدود شد", "Logout": "خروج", "Admin password created": "رمز مدیر ساخته شد", "Password changed": "رمز تغییر کرد", "Password change failed": "تغییر رمز ناموفق", "Settings changed": "تنظیمات تغییر کرد", "Update action": "عملیات به‌روزرسانی", "Unauthorized subscription access": "دسترسی غیرمجاز به اشتراک", "Invalid session": "نشست نامعتبر", "Log cleared": "لاگ پاک شد", "Wrong captcha": "کد تصویر اشتباه", "Loading...": "در حال بارگذاری...", "No events.": "رویدادی نیست.", "All Feeds Active": "همه‌ی فیدها فعال", "Theme updated": "تم عوض شد", "Copied": "کپی شد", "Panel login": "ورود به پنل", "Panel logout": "خروج از پنل", "Wrong password": "رمز اشتباه", "Administrator password created": "رمز مدیر ساخته شد", "Administrator password changed": "رمز مدیر تغییر کرد", "Too many failed attempts - try again in 15 minutes": "تلاش‌های ناموفق زیاد - ۱۵ دقیقه‌ی دیگر امتحان کنید", "Wrong or expired captcha": "کد تصویر اشتباه یا منقضی", "Expired or invalid session cookie": "کوکی نشست منقضی یا نامعتبر", "Security log cleared": "لاگ امنیتی پاک شد", "Wrong password while changing password": "رمز اشتباه هنگام تغییر رمز", "System & Security Settings": "تنظیمات سیستم و امنیت", "System Dashboard": "داشبورد سیستم", "Pastel proxy command center & live tunnel stats": "مرکز فرمان پروکسی و آمار زنده‌ی تونل", "WARP & Amnezia Noise Engine": "موتور WARP و نویز Amnezia", "WireGuard credentials, reserved bytes & junk packet obfuscation": "اعتبارنامه‌های WireGuard، بایت‌های رزرو و مبهم‌سازی با بسته‌ی زائد", "Client Subscriptions & Feeds": "اشتراک‌ها و فیدهای کلاینت", "Live VLESS, Trojan, Clash.Meta, Sing-box & DoH feeds": "فیدهای زنده‌ی VLESS، Trojan، Clash.Meta، Sing-box و DoH", "Proxy Protocols & Inbound": "پروتکل‌های پروکسی و ورودی", "UUID credentials, clean IP fronting & local listening rules": "اعتبارنامه‌ی UUID، فرانتینگ آی‌پی تمیز و قوانین شنود محلی", "DNS Gateway & Upstream Resolver": "درگاه DNS و حل‌کننده‌ی بالادست", "Manage upstream DoH endpoints & test real-time query latency": "مدیریت آدرس‌های DoH بالادست و تست تأخیر لحظه‌ای پرس‌وجو", "Routing Presets & Chain Proxy": "پیش‌تنظیم‌های مسیریابی و پروکسی زنجیره‌ای", "Geo-bypass rules, TLS ClientHello fragmentation & upstream chaining": "قوانین عبور جغرافیایی، فرگمنت ClientHello و زنجیره‌ی بالادست", "Administrator KV password, Node Share P2P sync & themes": "رمز مدیر در KV، همگام‌سازی نود و تم‌ها", "Generated new UUID!": "UUID جدید ساخته شد!", "Generated new Trojan password!": "رمز Trojan جدید ساخته شد!", "Generated new Sub token!": "توکن اشتراک جدید ساخته شد!", "Please enter a domain to resolve!": "یک دامنه برای حل کردن وارد کنید!", "Reset to default Worker host": "به هاست پیش‌فرض ورکر برگشت", "Please paste JSON configuration first!": "ابتدا پیکربندی JSON را بچسبانید!", "Panel Version": "نسخه‌ی پنل", "Update": "به‌روزرسانی", "Your subscription": "اشتراک شما", "One link for every app. Paste it in your client, or scan the QR code with your phone.": "یک لینک برای همه‌ی برنامه‌ها. آن را داخل برنامه‌ی خودتان وارد کنید یا کد QR را با گوشی اسکن کنید.", "Copy link": "کپی لینک", "Show QR": "نمایش QR", "Quick connect": "اتصال سریع", "Tap your app to add the subscription automatically.": "روی برنامه‌ی خودتان بزنید تا اشتراک به‌صورت خودکار اضافه شود.", "All platforms": "همه‌ی پلتفرم‌ها", "Android": "اندروید", "iOS": "آیفون", "Windows": "ویندوز", "Windows / Mac": "ویندوز / مک", "Subscription formats": "فرمت‌های اشتراک", "Pick the format your app supports.": "فرمتی را انتخاب کنید که برنامه‌ی شما پشتیبانی می‌کند.", "Universal (Base64)": "عمومی (Base64)", "v2rayN, v2rayNG, Streisand, Hiddify": "v2rayN، v2rayNG، Streisand، Hiddify", "JSON profile with DNS and routing": "پروفایل JSON همراه با DNS و مسیریابی", "YAML profile with rules": "پروفایل YAML همراه با قوانین", "Full client configuration": "پیکربندی کامل کلاینت", "Simple list of VLESS links": "فهرست ساده‌ی لینک‌های VLESS", "Simple list of Trojan links": "فهرست ساده‌ی لینک‌های Trojan", "VLESS only": "فقط VLESS", "Trojan only": "فقط Trojan", "How to connect": "طرز اتصال", "Install a client app (v2rayNG, Hiddify, Streisand or Shadowrocket).": "یک برنامه‌ی کلاینت نصب کنید (v2rayNG، Hiddify، Streisand یا Shadowrocket).", "Copy the subscription link and add it in the app under Subscriptions.": "لینک اشتراک را کپی کنید و در بخش اشتراک‌های برنامه اضافه کنید.", "Update the subscription, pick a server and connect.": "اشتراک را به‌روزرسانی کنید، یک سرور انتخاب کنید و وصل شوید.", "Advanced options": "گزینه‌های پیشرفته", "Need a server or help?": "سرور یا راهنمایی می‌خواهید؟", "Message us on Telegram": "در تلگرام پیام بدهید", "Subscription": "اشتراک", "Dual-Protocol Proxy": "پروکسی VLESS و Trojan", "VLESS & Trojan tunneling over WebSocket": "تونل VLESS و Trojan روی WebSocket"},RULES=[["^Theme updated: (.*)$", "تم تغییر کرد: $1"], ["^Selected DoH: (.*)$", "DoH انتخاب شد: $1"], ["^Selected Clean IP: (.*)$", "آی‌پی تمیز انتخاب شد: $1"], ["^Loaded (.*)\\\\. Edit anything, then save\\\\.$", "«$1» بارگذاری شد. هر چیزی را ویرایش کنید و ذخیره کنید."], ["^Imported (\\\\d+) settings! Reloading\\\\.\\\\.\\\\.$", "$1 تنظیم وارد شد! در حال بارگذاری مجدد..."], ["^Updated to v(.*)! Reloading\\\\.\\\\.\\\\.$", "به نسخه‌ی v$1 به‌روز شد! در حال بارگذاری مجدد..."], ["^Update v(.*) available$", "به‌روزرسانی v$1 موجود است"], ["^Welcome to Pars Proxy Panel!.*$", "به پنل پارس پروکسی خوش آمدید!"]].map(function(r){return[new RegExp(r[0]),r[1]]});
var html=document.documentElement,lang='fa',busy=false;
try{lang=localStorage.getItem('pp_lang')||'fa'}catch(e){}
function key(t){return t.replace(/\\s+/g,' ').trim()}
function fa(k){if(FA[k]!==undefined)return FA[k];for(var i=0;i<RULES.length;i++){if(RULES[i][0].test(k))return k.replace(RULES[i][0],RULES[i][1])}return null}
function node(n){
 var o=n.__o!==undefined?n.__o:n.nodeValue,k=key(o);
 if(!k)return;
 if(lang==='fa'){var v=fa(k);if(v!==null){var m=o.match(/^(\\s*)[\\s\\S]*?(\\s*)$/);n.__o=o;n.nodeValue=m[1]+v+m[2]}}
 else if(n.__o!==undefined){n.nodeValue=n.__o;n.__o=undefined}
}
function attrs(el){
 ['placeholder','title','aria-label'].forEach(function(a){
  if(!el.getAttribute)return;var cur=el.getAttribute(a);if(cur==null)return;
  el.__a=el.__a||{};var o=el.__a[a]!==undefined?el.__a[a]:cur,k='@'+key(o);
  if(lang==='fa'){var v=FA[k];if(v!==undefined){el.__a[a]=o;el.setAttribute(a,v)}}
  else if(el.__a[a]!==undefined){el.setAttribute(a,el.__a[a]);delete el.__a[a]}
 })
}
function run(root){
 busy=true;
 try{
  var w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,{acceptNode:function(n){var p=n.parentNode&&n.parentNode.nodeName;return(p==='SCRIPT'||p==='STYLE'||p==='TEXTAREA'||p==='CODE'&&n.nodeValue.length<4)?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT}});
  var n,list=[];while(n=w.nextNode())list.push(n);list.forEach(node);
  if(root.querySelectorAll){attrs(root);root.querySelectorAll('[placeholder],[title],[aria-label]').forEach(attrs)}
 }catch(e){}
 busy=false;
}
function setLang(l){
 lang=l;try{localStorage.setItem('pp_lang',l)}catch(e){}
 html.setAttribute('lang',l);html.setAttribute('dir',l==='fa'?'rtl':'ltr');html.classList.toggle('pp-fa',l==='fa');
 try{localStorage.setItem('wd_direction',l==='fa'?'rtl':'ltr')}catch(e){}
 run(document.body);
 document.querySelectorAll('.rtl-toggle-btn').forEach(function(b){b.textContent=l==='fa'?'EN':'فارسی'});
}
window.toggleRtl=function(){setLang(lang==='fa'?'en':'fa')};
window.updateRtlButtons=function(){document.querySelectorAll('.rtl-toggle-btn').forEach(function(b){b.textContent=lang==='fa'?'EN':'فارسی'})};
var obs=new MutationObserver(function(ms){
 obs.disconnect();
 try{ms.forEach(function(m){m.addedNodes.forEach(function(a){if(a.nodeType===3)node(a);else if(a.nodeType===1)run(a)})})}catch(e){}
 obs.observe(document.body,{childList:true,subtree:true})
});
obs.observe(document.body,{childList:true,subtree:true});
setLang(lang);
html.classList.remove('pp-wait');
})();
</script>
</body>
</html>`;
}
function renderLoginPage(options) {
  const errorAlert = options.error ? `
    <div style="background: rgba(254, 226, 226, 0.9); border: 1.5px solid #FDA4AF; color: #991B1B; padding: 10px 14px; border-radius: 10px; margin-bottom: 16px; font-size: 13px; display: flex; align-items: center; gap: 8px;">
      <span><svg class="ic"><use href="#ic-alert"/></svg></span>
      <span>${escapeHtml(options.error)}</span>
    </div>` : "";
  const defaultHint = options.isDefaultPassword ? `
    <div style="background: var(--theme-primary-soft); border: 1px dashed var(--theme-border-hover); color: var(--theme-primary); padding: 10px 14px; border-radius: 10px; margin-top: 18px; font-size: 12px; text-align: center;">
      <span><svg class="ic"><use href="#ic-bulb"/></svg> Default dev password is: <strong>${APP_CONFIG.defaultDevPassword}</strong></span>
    </div>` : "";
  const content = `
  <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px;">
    <div class="card" style="width: 100%; max-width: 400px; padding: 30px 24px; border-radius: 18px; position: relative; overflow: hidden; box-shadow: 0 20px 48px -10px var(--theme-shadow), 0 0 24px var(--theme-glow);">
      
      <!-- Top Pastel Arc -->
      <div style="position: absolute; top: 0; left: 0; right: 0; height: 4px; background: linear-gradient(90deg, var(--theme-primary), var(--theme-secondary), var(--theme-accent));"></div>

      <!-- Mascot & Brand Title -->
      <div style="display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 22px;">
        <div style="margin-bottom: 10px; filter: drop-shadow(0 6px 14px var(--theme-glow));">
          ${MASCOT_SVG}
        </div>
        <h1 style="font-size: 22px; color: var(--theme-text-primary); margin-bottom: 4px;">Pars Proxy Panel</h1>
        <p style="color: var(--theme-text-muted); font-size: 13px;">Welcome back, Master! Please enter your key <svg class="ic"><use href="#ic-alert"/></svg></p>
        
        <div style="display: flex; align-items: center; gap: 8px; margin-top: 10px; flex-wrap: wrap; justify-content: center;">
          <span class="badge badge-sky"><svg class="ic"><use href="#ic-sparkle"/></svg> v${APP_CONFIG.version} Ethereal Cloud</span>
          <div class="theme-pill-control" style="padding: 2px 8px;">
            <select class="theme-selector-dropdown" onchange="setParsTheme(this.value)">
              <option value="theme-1">ماه آبی</option>
              <option value="theme-2">معبد بنفش</option>
              <option value="theme-3">غروب آمتیست</option>
              <option value="theme-4">اتاق سرخ</option>
            </select>
            <button type="button" class="theme-dice-btn" onclick="randomizeParsTheme()" title="Randomize Theme" style="width: 20px; height: 20px; font-size: 10px;"><svg class="ic"><use href="#ic-dice"/></svg></button>
          </div>
        </div>
      </div>

      ${errorAlert}

      <form action="/panel/login" method="POST">
        <div class="form-group">
          <label class="form-label" for="password">Panel Password</label>
          <input 
            type="password" 
            id="password" 
            name="password" 
            class="form-control" 
            placeholder="\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" 
            required 
            autofocus
            style="letter-spacing: 2px; height: 42px;"
          />
        </div>

        <div class="form-group">
          <label class="form-label" for="captcha">Security code</label>
          <div style="display:flex;gap:8px;align-items:center">
            <img id="captchaImg" src="/panel/captcha" alt="captcha" width="190" height="64" style="border-radius:10px;border:1px solid var(--theme-border);flex:none;max-width:60%;height:auto">
            <button type="button" class="btn btn-secondary btn-sm" title="Refresh" onclick="document.getElementById('captchaImg').src='/panel/captcha?r='+Date.now();document.getElementById('captcha').value=''" style="height:42px"><svg class="ic"><use href="#ic-refresh"/></svg></button>
          </div>
          <input type="text" id="captcha" name="captcha" class="form-control" maxlength="5" autocomplete="off" autocapitalize="characters" spellcheck="false" required placeholder="X7K2M" style="letter-spacing: 4px; height: 42px; margin-top: 8px; text-transform: uppercase; direction: ltr; text-align: center;" />
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%; height: 42px; font-size: 14.5px; margin-top: 6px;">
          <span>Unlock Pars Proxy</span>
          <span><svg class="ic"><use href="#ic-shield"/></svg><svg class="ic"><use href="#ic-sparkle"/></svg></span>
        </button>
      </form>

      ${defaultHint}

      <div style="margin-top: 22px; text-align: center; font-size: 11.5px; color: var(--theme-text-muted);">
        Pars Proxy Panel &bull; Encrypted DNS &amp; Proxy Dashboard
        <div style="margin-top: 8px;">
          <a href="${APP_CONFIG.telegramChannel}" target="_blank" rel="noopener noreferrer" style="display: inline-flex; align-items: center; gap: 6px; font-weight: 700; color: var(--theme-primary);">
            <span><svg class="ic"><use href="#ic-send"/></svg></span><span>@matixnet</span>
          </a>
        </div>
      </div>

    </div>
  </div>
  `;
  return renderPageLayout({
    title: "Login",
    content
  });
}
function renderSetupPage(options) {
  const errorAlert = options.error ? `
    <div style="background: rgba(254, 226, 226, 0.9); border: 1.5px solid #FDA4AF; color: #991B1B; padding: 10px 14px; border-radius: 10px; margin-bottom: 16px; font-size: 13px; display: flex; align-items: center; gap: 8px;">
      <span><svg class="ic"><use href="#ic-alert"/></svg></span>
      <span>${escapeHtml(options.error)}</span>
    </div>` : "";
  const content = `
  <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px;">
    <div class="card" style="width: 100%; max-width: 420px; padding: 30px 24px; border-radius: 18px; position: relative; overflow: hidden; box-shadow: 0 20px 48px -10px var(--theme-shadow), 0 0 24px var(--theme-glow);">
      
      <!-- Top Pastel Arc -->
      <div style="position: absolute; top: 0; left: 0; right: 0; height: 4px; background: linear-gradient(90deg, var(--theme-primary), var(--theme-secondary), var(--theme-accent));"></div>

      <!-- Mascot & Brand Title -->
      <div style="display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 20px;">
        <div style="margin-bottom: 10px; filter: drop-shadow(0 6px 14px var(--theme-glow));">
          ${MASCOT_SVG}
        </div>
        <h1 style="font-size: 22px; color: var(--theme-text-primary); margin-bottom: 4px;">Pars Proxy Setup</h1>
        <p style="color: var(--theme-text-muted); font-size: 13px;">Create administrator password to secure instance <svg class="ic"><use href="#ic-alert"/></svg></p>
        <div style="margin-top: 8px;">
          <span class="badge badge-sky"><svg class="ic"><use href="#ic-sparkle"/></svg> First-Run Setup &bull; v${APP_CONFIG.version}</span>
        </div>
      </div>

      ${errorAlert}

      <div style="background: var(--theme-primary-soft); border: 1px dashed var(--theme-border-hover); color: var(--theme-text-primary); padding: 10px 14px; border-radius: 10px; margin-bottom: 18px; font-size: 12px; line-height: 1.45;">
        <span><svg class="ic"><use href="#ic-bulb"/></svg> <strong>Private KV Storage:</strong> Password is stored in your private KV (<code>MKV</code>).</span>
      </div>

      <form action="/panel/setup" method="POST">
        <div class="form-group">
          <label class="form-label" for="password">Create Password</label>
          <input 
            type="password" 
            id="password" 
            name="password" 
            class="form-control" 
            placeholder="At least 8 characters" 
            required 
            minlength="8"
            autofocus
            style="letter-spacing: 1px; height: 40px;"
          />
        </div>

        <div class="form-group">
          <label class="form-label" for="confirmPassword">Confirm Password</label>
          <input 
            type="password" 
            id="confirmPassword" 
            name="confirmPassword" 
            class="form-control" 
            placeholder="Repeat password exactly" 
            required 
            minlength="8"
            style="letter-spacing: 1px; height: 40px;"
          />
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%; height: 42px; font-size: 14.5px; margin-top: 8px;">
          <span>Complete Setup &amp; Unlock</span>
          <span><svg class="ic"><use href="#ic-shield"/></svg><svg class="ic"><use href="#ic-sparkle"/></svg></span>
        </button>
      </form>

      <div style="margin-top: 22px; text-align: center; font-size: 11.5px; color: var(--theme-text-muted);">
        Pars Proxy Panel &bull; Encrypted DNS &amp; Proxy Dashboard
        <div style="margin-top: 8px;">
          <a href="${APP_CONFIG.telegramChannel}" target="_blank" rel="noopener noreferrer" style="display: inline-flex; align-items: center; gap: 6px; font-weight: 700; color: var(--theme-primary);">
            <span><svg class="ic"><use href="#ic-send"/></svg></span><span>@matixnet</span>
          </a>
        </div>
      </div>

    </div>
  </div>
  `;
  return renderPageLayout({
    title: "First-Run Setup",
    content
  });
}
var CAPTCHA_COOKIE = "pp_cap";
var CAPTCHA_TTL_MS = 18e4;
function captchaRandInt(n) {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] % n;
}
async function captchaMac(env2, text) {
  const secret = await getJwtSecret(env2);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("captcha:" + secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function captchaSvg(code) {
  const W = 190, H = 64, colors = ["#7DD3FC", "#F0ABFC", "#FDE68A", "#86EFAC", "#FDA4AF", "#C4B5FD"];
  let out = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="${W}" height="${H}" rx="10" fill="#0B1020"/>`;
  for (let i = 0; i < 9; i++) {
    const c = colors[captchaRandInt(colors.length)];
    out += `<path d="M${captchaRandInt(W)} ${captchaRandInt(H)} C${captchaRandInt(W)} ${captchaRandInt(H)} ${captchaRandInt(W)} ${captchaRandInt(H)} ${captchaRandInt(W)} ${captchaRandInt(H)}" stroke="${c}" stroke-opacity=".45" stroke-width="${1 + captchaRandInt(2)}" fill="none"/>`;
  }
  for (let i = 0; i < 40; i++) out += `<circle cx="${captchaRandInt(W)}" cy="${captchaRandInt(H)}" r="${1 + captchaRandInt(2)}" fill="${colors[captchaRandInt(colors.length)]}" fill-opacity=".5"/>`;
  [...code].forEach((ch, i) => {
    const x = 20 + i * 31 + captchaRandInt(6), y = 42 + captchaRandInt(10) - 5, rot = captchaRandInt(50) - 25, size = 30 + captchaRandInt(8);
    out += `<text x="${x}" y="${y}" font-size="${size}" font-weight="800" font-family="Verdana,DejaVu Sans,monospace" fill="${colors[captchaRandInt(colors.length)]}" transform="rotate(${rot} ${x} ${y}) skewX(${captchaRandInt(20) - 10})">${ch}</text>`;
  });
  for (let i = 0; i < 3; i++) out += `<path d="M0 ${10 + captchaRandInt(H - 20)} Q${W / 2} ${captchaRandInt(H)} ${W} ${10 + captchaRandInt(H - 20)}" stroke="#E2E8F0" stroke-opacity=".55" stroke-width="1.6" fill="none"/>`;
  return out + "</svg>";
}
async function handleCaptcha(request, env2) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  for (let i = 0; i < 5; i++) code += alphabet[captchaRandInt(alphabet.length)];
  const exp = Date.now() + CAPTCHA_TTL_MS;
  const nonce = crypto.randomUUID().slice(0, 8);
  const mac = await captchaMac(env2, `${code}|${exp}|${nonce}`);
  const secure = new URL(request.url).protocol === "https:" ? " Secure;" : "";
  return new Response(captchaSvg(code), {
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "Set-Cookie": `${CAPTCHA_COOKIE}=${exp}.${nonce}.${mac}; Path=/panel; Max-Age=${CAPTCHA_TTL_MS / 1e3}; HttpOnly; SameSite=Lax;${secure}`
    }
  });
}
async function captchaVerify(env2, request, input) {
  try {
    const raw = parseCookies(request)[CAPTCHA_COOKIE] || "";
    const [exp, nonce, mac] = raw.split(".");
    const code = String(input || "").trim().toUpperCase();
    if (!exp || !nonce || !mac || code.length !== 5 || Number(exp) < Date.now()) return false;
    const expected = await captchaMac(env2, `${code}|${exp}|${nonce}`);
    return expected === mac;
  } catch {
    return false;
  }
}
const CAPTCHA_CLEAR_COOKIE = `${CAPTCHA_COOKIE}=; Path=/panel; Max-Age=0; HttpOnly; SameSite=Lax;`;
var SEC_LOG_KEY = "security:log";
var SEC_LOG_MAX = 300;
var SEC_LOGIN_WINDOW_MS = 15 * 60 * 1e3;
var SEC_LOGIN_MAX_FAILS = 5;
var secThrottle = /* @__PURE__ */ new Map();
function secClientIp(request) {
  const h = request.headers;
  return (h.get("cf-connecting-ip") || (h.get("x-forwarded-for") || "").split(",")[0] || "unknown").trim();
}
async function secLogRead(env2) {
  try {
    const kv = getKV(env2);
    const raw = kv ? await kv.get(SEC_LOG_KEY) : null;
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}
async function secLog(env2, request, type, sev, detail = "") {
  try {
    const kv = getKV(env2);
    if (!kv) return;
    const ip = secClientIp(request);
    const now = Date.now();
    if (["sub_unauthorized", "login_blocked", "session_invalid", "captcha_fail"].includes(type)) {
      const key = type + "|" + ip;
      if (now - (secThrottle.get(key) || 0) < 6e4) return;
      secThrottle.set(key, now);
      if (secThrottle.size > 500) secThrottle.clear();
    }
    const list = await secLogRead(env2);
    list.unshift({
      t: now,
      type,
      sev,
      ip,
      cc: request.cf && request.cf.country || "",
      ua: (request.headers.get("user-agent") || "").slice(0, 90),
      path: new URL(request.url).pathname,
      d: String(detail).slice(0, 160)
    });
    await kv.put(SEC_LOG_KEY, JSON.stringify(list.slice(0, SEC_LOG_MAX)));
  } catch {
  }
}
async function secRecentLoginFails(env2, ip) {
  const since = Date.now() - SEC_LOGIN_WINDOW_MS;
  const list = await secLogRead(env2);
  let n = 0;
  for (const e of list) {
    if (e.t < since) break;
    if (e.ip === ip && e.type === "login_ok") break;
    if (e.ip === ip && e.type === "login_fail") n++;
  }
  return n;
}
async function handleSetup(request, env2) {
  const url = new URL(request.url);
  const isConfigured = await hasConfiguredPassword(env2);
  if (isConfigured) {
    const cookies = parseCookies(request);
    const existingToken = cookies[APP_CONFIG.cookieName];
    if (existingToken && await verifySessionToken(existingToken, env2)) {
      return Response.redirect(`${url.origin}/panel`, 302);
    }
    return Response.redirect(`${url.origin}/panel/login`, 302);
  }
  if (request.method === "POST") {
    let password = "";
    let confirmPassword = "";
    const contentType = request.headers.get("content-type") || "";
    if (contentType.includes("application/x-www-form-urlencoded") || contentType.includes("multipart/form-data")) {
      const formData = await request.formData();
      password = String(formData.get("password") || "").trim();
      confirmPassword = String(formData.get("confirmPassword") || "").trim();
    } else if (contentType.includes("application/json")) {
      const body = await request.json().catch(() => ({}));
      password = String(body.password || "").trim();
      confirmPassword = String(body.confirmPassword || "").trim();
    }
    if (!password || password.length < 8) {
      const html22 = renderSetupPage({ error: "Password must be at least 8 characters long." });
      return new Response(html22, { status: 400, headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (password !== confirmPassword) {
      const html22 = renderSetupPage({ error: "Passwords do not match. Please verify and re-enter." });
      return new Response(html22, { status: 400, headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    try {
      await setPassword(password, env2);
      await secLog(env2, request, "setup", "warn", "Administrator password created");
      const token = await createSessionToken("admin", env2);
      const isSecure = url.protocol === "https:";
      const cookieHeader = createSessionCookie(token, isSecure);
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/panel?setup=success",
          "Set-Cookie": cookieHeader
        }
      });
    } catch (err) {
      const html22 = renderSetupPage({ error: err.message || "Failed to save password to KV." });
      return new Response(html22, { status: 500, headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
  }
  const html2 = renderSetupPage({});
  return new Response(html2, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}
async function handleLogin(request, env2) {
  const url = new URL(request.url);
  const isConfigured = await hasConfiguredPassword(env2);
  if (!isConfigured) {
    if (request.method === "POST") {
      return await handleSetup(request, env2);
    }
    const html22 = renderSetupPage({});
    return new Response(html22, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8" }
    });
  }
  const cookies = parseCookies(request);
  const existingToken = cookies[APP_CONFIG.cookieName];
  if (existingToken) {
    const session = await verifySessionToken(existingToken, env2);
    if (session) {
      return Response.redirect(`${url.origin}/panel`, 302);
    }
  }
  if (request.method === "POST") {
    let submittedPassword = "";
    let submittedCaptcha = "";
    const contentType = request.headers.get("content-type") || "";
    if (contentType.includes("application/x-www-form-urlencoded") || contentType.includes("multipart/form-data")) {
      const formData = await request.formData();
      submittedPassword = String(formData.get("password") || "");
      submittedCaptcha = String(formData.get("captcha") || "");
    } else if (contentType.includes("application/json")) {
      const body = await request.json().catch(() => ({}));
      submittedPassword = String(body.password || "");
      submittedCaptcha = String(body.captcha || "");
    }
    const clientIp = secClientIp(request);
    if (await secRecentLoginFails(env2, clientIp) >= SEC_LOGIN_MAX_FAILS) {
      await secLog(env2, request, "login_blocked", "critical", "Too many failed attempts - try again in 15 minutes");
      return new Response(renderLoginPage({ error: "Too many failed attempts. Try again in 15 minutes.", isDefaultPassword: false }), {
        status: 429,
        headers: { "Content-Type": "text/html; charset=utf-8", "Retry-After": "900" }
      });
    }
    if (!await captchaVerify(env2, request, submittedCaptcha)) {
      await secLog(env2, request, "captcha_fail", "warn", "Wrong or expired captcha");
      return new Response(renderLoginPage({ error: "Captcha code is incorrect. Please try again.", isDefaultPassword: false }), {
        status: 401,
        headers: { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": CAPTCHA_CLEAR_COOKIE }
      });
    }
    const isValid = await verifyPassword(submittedPassword, env2);
    if (isValid) {
      await secLog(env2, request, "login_ok", "info", "Panel login");
      const token = await createSessionToken("admin", env2);
      const isSecure = url.protocol === "https:";
      const cookieHeader = createSessionCookie(token, isSecure);
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/panel?login=success",
          "Set-Cookie": cookieHeader
        }
      });
    } else {
      await secLog(env2, request, "login_fail", "warn", "Wrong password");
      const html22 = renderLoginPage({
        error: "Incorrect password! Please try again with love",
        isDefaultPassword: false
      });
      return new Response(html22, {
        status: 401,
        headers: { "Content-Type": "text/html; charset=utf-8" }
      });
    }
  }
  const errorParam = url.searchParams.get("error");
  const html2 = renderLoginPage({
    error: errorParam ? decodeURIComponent(errorParam) : void 0,
    isDefaultPassword: false
  });
  return new Response(html2, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}
async function handleLogout(request, env2) {
  await secLog(env2, request, "logout", "info", "Panel logout");
  return new Response(null, {
    status: 302,
    headers: {
      Location: "/panel/login",
      "Set-Cookie": createClearCookie()
    }
  });
}
function renderSubscriptionUi(u, opts) {
  opts = opts || {};
  const enc = encodeURIComponent;
  const name = "Pars%20Proxy";
  const main = u.main;
  const apps = [
    ["v2rayNG", "Android", "android", `v2rayng://install-sub?url=${enc(main)}&name=${name}`],
    ["Hiddify", "All platforms", "globe2", `hiddify://import/${main}#${name}`],
    ["Streisand", "iOS", "apple", `streisand://import/${main}`],
    ["Shadowrocket", "iOS", "apple", `shadowrocket://add/sub://${btoa(main)}?remark=${name}`],
    ["v2rayN", "Windows", "windows", `v2rayn://install-sub?url=${enc(main)}&name=${name}`],
    ["NekoBox", "Android", "android", `sn://subscription?url=${enc(main)}&name=${name}`],
    ["Sing-box", "All platforms", "box", `sing-box://import-remote-profile?url=${enc(u.singbox)}#${name}`],
    ["Clash Verge", "Windows / Mac", "monitor", `clash://install-config?url=${enc(u.clash)}`]
  ].map(([n, p, ic, href]) => `<a class="app-tile" href="${href}"><i><svg class="ic"><use href="#ic-${ic}"/></svg></i><span><b>${n}</b><small>${p}</small></span></a>`).join("");
  const fmt = (icon, title, desc, url, label) => `<div class="fmt-tile"><header><svg class="ic"><use href="#ic-${icon}"/></svg><b>${title}</b></header><p>${desc}</p><div class="acts"><button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${url}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button><button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('${label}', '${url}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button><a href="${url}" target="_blank" rel="noopener" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-external"/></svg> Preview</a></div></div>`;
  const formats = opts.publicPage ? "" : `
    <div class="sub-sec"><h3>Subscription formats</h3><span>Pick the format your app supports.</span></div>
    <div class="fmt-grid">
      ${fmt("link", "Universal (Base64)", "v2rayN, v2rayNG, Streisand, Hiddify", main, "Universal")}
      ${fmt("box", "Sing-box", "JSON profile with DNS and routing", u.singbox, "Sing-box")}
      ${fmt("shield", "Clash / Mihomo", "YAML profile with rules", u.clash, "Clash")}
      ${fmt("layers", "Xray JSON", "Full client configuration", u.xrayJson, "Xray JSON")}
      ${fmt("bolt", "VLESS only", "Simple list of VLESS links", u.vless, "VLESS")}
      ${fmt("key", "Trojan only", "Simple list of Trojan links", u.trojan, "Trojan")}
    </div>`;
  return `
  <div class="sub-hero">
    <div style="position:relative;z-index:1">
      <h2>Your subscription</h2>
      <p>One link for every app. Paste it in your client, or scan the QR code with your phone.</p>
      <div class="sub-chips"><span class="sub-chip"><svg class="ic"><use href="#ic-bolt"/></svg> VLESS</span><span class="sub-chip"><svg class="ic"><use href="#ic-shield"/></svg> Trojan</span><span class="sub-chip"><svg class="ic"><use href="#ic-lock"/></svg> Shadowsocks</span></div>
      <div class="sub-link">
        <input type="text" readonly class="form-control" value="${main}" onclick="this.select()" />
        <button type="button" class="btn btn-primary" onclick="copyToClipboard('${main}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy link</button>
        <button type="button" class="btn btn-secondary" onclick="showQrModal('Subscription', '${main}')"><svg class="ic"><use href="#ic-qr"/></svg> Show QR</button>
      </div>
    </div>
    <div class="hero-qr" id="heroQr" onclick="showQrModal('Subscription', '${main}')"></div>
    <script>try{document.getElementById('heroQr').innerHTML=ppQr.svg(${JSON.stringify(main)},{border:0})}catch(e){}</script>
  </div>
  <div class="sub-sec"><h3>Quick connect</h3><span>Tap your app to add the subscription automatically.</span></div>
  <div class="app-grid">${apps}</div>
  ${formats}
  <div class="sub-sec"><h3>How to connect</h3></div>
  <div class="steps">
    <div class="step">Install a client app (v2rayNG, Hiddify, Streisand or Shadowrocket).</div>
    <div class="step">Copy the subscription link and add it in the app under Subscriptions.</div>
    <div class="step">Update the subscription, pick a server and connect.</div>
  </div>
  <div class="sub-support"><div><b>Need a server or help?</b></div><a class="btn btn-primary" href="https://t.me/matixnet" target="_blank" rel="noopener"><svg class="ic"><use href="#ic-send"/></svg> Message us on Telegram</a></div>`;
}
function renderSubscriptionPage(u, host) {
  return renderPageLayout({ title: "Subscription", content: `<div class="sub-page"><div style="display:flex;align-items:center;gap:10px;margin-bottom:18px"><svg class="ic" style="width:46px;height:30px;color:var(--theme-primary)"><use href="#ic-logo"/></svg><b style="font-size:17px">Pars Proxy</b></div>${renderSubscriptionUi(u, { publicPage: true })}</div>` });
}
function renderDashboardPage(options) {
  const { settings } = options;
  const initialTab = options.initialTab || "overview";
  const defaultPasswordBanner = options.isDefaultPassword ? `
    <div style="background: rgba(254, 226, 226, 0.9); border: 1.5px solid #FDA4AF; border-radius: 14px; padding: 12px 18px; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between; gap: 14px;">
      <div style="display: flex; align-items: center; gap: 10px;">
        <span style="font-size: 20px;">\u26A0\uFE0F</span>
        <div>
          <strong style="color: #9F1239; font-family: 'Quicksand', sans-serif; font-size: 13.5px;">Default Dev Password Active</strong>
          <p style="color: #BE123C; font-size: 12px; margin-top: 1px;">Your panel is using the fallback password (<code>${APP_CONFIG.defaultDevPassword}</code>). Please set a secure password in Settings.</p>
        </div>
      </div>
      <button type="button" onclick="switchTab('settings')" class="btn btn-sm btn-secondary" style="background: #FFFFFF; border-color: #FECDD3; color: #E11D48; white-space: nowrap;">
        Go to Settings
      </button>
    </div>` : "";
  const flashAlert = options.flashMessage ? `
    <div style="background: ${options.flashMessage.type === "success" ? "rgba(236, 253, 245, 0.9)" : "rgba(254, 242, 242, 0.9)"}; border: 1.5px solid ${options.flashMessage.type === "success" ? "#A7F3D0" : "#FCA5A5"}; color: ${options.flashMessage.type === "success" ? "#065F46" : "#991B1B"}; padding: 10px 16px; border-radius: 12px; margin-bottom: 16px; font-size: 13px; display: flex; align-items: center; gap: 8px;">
      <span>${options.flashMessage.type === "success" ? "" : "\u26A0\uFE0F"}</span>
      <span>${options.flashMessage.text}</span>
    </div>` : "";
  const tokenParam = `?token=${encodeURIComponent(settings.subToken)}`;
  const shareTokenParam = `?token=${encodeURIComponent(settings.nodeShareToken)}`;
  const subUrls = {
    xrayJson: `${options.plain ? "http" : "https"}://${options.host}/sub/xray${tokenParam}&format=json`,
    vless: `${options.plain ? "http" : "https"}://${options.host}/sub/vless${tokenParam}`,
    trojan: `${options.plain ? "http" : "https"}://${options.host}/sub/trojan${tokenParam}`,
    singbox: `${options.plain ? "http" : "https"}://${options.host}/sub/singbox${tokenParam}`,
    clash: `${options.plain ? "http" : "https"}://${options.host}/sub/clash${tokenParam}`,
    xray: `${options.plain ? "http" : "https"}://${options.host}/sub/xray${tokenParam}`,
    xrayJson: `${options.plain ? "http" : "https"}://${options.host}/sub/xray-json${tokenParam}`,
    warp: `${options.plain ? "http" : "https"}://${options.host}/sub/warp${tokenParam}`,
    amnezia: `${options.plain ? "http" : "https"}://${options.host}/sub/amnezia${tokenParam}`,
    openvpn: `${options.plain ? "http" : "https"}://${options.host}/sub/openvpn${tokenParam}`,
    ss: `${options.plain ? "http" : "https"}://${options.host}/sub/ss${tokenParam}`,
    doh: `${options.plain ? "http" : "https"}://${options.host}/dns-query`,
    nodeExport: `${options.plain ? "http" : "https"}://${options.host}/api/node/export${shareTokenParam}`
  };
  const wsProxyEndpoint = `${options.plain ? "ws" : "wss"}://${options.host}${settings.proxyPath}`;
  const hasWarp = Boolean(settings.warpPrivateKey);
  const warpBadge = hasWarp ? settings.warpProEnabled ? '<span class="badge badge-sakura">Warp Pro Active</span>' : '<span class="badge badge-mint">Warp Basic Active</span>' : '<span class="badge badge-lavender">Warp Idle</span>';
  const chainBadge = settings.chainEnabled ? `<span class="badge badge-mint">Chain: ${settings.chainType.toUpperCase()}</span>` : '<span class="badge badge-lavender">Chain Off</span>';
  const content = `
  <div class="drawer-backdrop" id="drawerBackdrop" onclick="closeSidebar()"></div>
  <script src="/panel/ppx.js" defer><\/script>

  <div class="app-layout">
    <!-- Slim Reference-Style Floating Glass Sidebar (258px desktop) -->
    <aside class="app-sidebar" id="appSidebar">
      <div>
        <div class="sidebar-brand">
          <div class="brand-mark">${MASCOT_SVG}</div>
          <div style="min-width: 0;">
            <div class="brand-title" style="font-size: 16px; line-height: 1.15;">Pars Proxy</div>
            <div class="brand-tagline">پنل مدیریت پروکسی</div>
          </div>
        </div>

        <!-- First-Level Navigation: Dashboard ALWAYS visible at the top! -->
        <nav class="sidebar-nav">
          <div class="nav-section">Panel</div>
          <button type="button" id="nav-overview" onclick="switchTab('overview')" class="nav-btn ${initialTab === "overview" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-chart"/></svg></span>
            <span>نمای کلی</span>
          </button>
          <button type="button" id="nav-inbounds" onclick="switchTab('inbounds')" class="nav-btn ${initialTab === "inbounds" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-server"/></svg></span>
            <span>اینباندها</span><span class="nav-tag">…</span>
          </button>
          <button type="button" id="nav-clients" onclick="switchTab('clients')" class="nav-btn ${initialTab === "clients" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-users"/></svg></span>
            <span>کاربران</span><span class="nav-tag">…</span>
          </button>
          <button type="button" id="nav-subset" onclick="switchTab('subset')" class="nav-btn ${initialTab === "subset" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-link"/></svg></span>
            <span>تنظیمات اشتراک</span>
          </button>
          <div class="nav-section">ابزارها و پیکربندی</div>
          <button type="button" id="nav-legacy" onclick="switchTab('legacy')" class="nav-btn ${initialTab === "legacy" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-bolt"/></svg></span>
            <span>ابزارها و DoH</span>
          </button>
          <button type="button" id="nav-warp" onclick="switchTab('warp')" class="nav-btn ${initialTab === "warp" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-bolt"/></svg></span>
            <span>WARP</span>
          </button>
          <button type="button" id="nav-subscriptions" onclick="switchTab('subscriptions')" class="nav-btn ${initialTab === "subscriptions" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-link"/></svg></span>
            <span>Subscriptions</span>
          </button>
          <button type="button" id="nav-protocols" onclick="switchTab('protocols')" class="nav-btn ${initialTab === "protocols" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-shield"/></svg></span>
            <span>Protocols</span>
          </button>
          <button type="button" id="nav-dns" onclick="switchTab('dns')" class="nav-btn ${initialTab === "dns" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-globe"/></svg></span>
            <span>DNS Settings</span>
          </button>
          <button type="button" id="nav-routing" onclick="switchTab('routing')" class="nav-btn ${initialTab === "routing" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-route"/></svg></span>
            <span>Routing &amp; Chain</span>
          </button>
          <button type="button" id="nav-settings" onclick="switchTab('settings')" class="nav-btn ${initialTab === "settings" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-gear"/></svg></span>
            <span>Settings</span>
          </button>
          <button type="button" id="nav-logs" onclick="switchTab('logs')" class="nav-btn ${initialTab === "logs" ? "active" : ""}">
            <span class="nav-icon"><svg class="ic"><use href="#ic-log"/></svg></span>
            <span>Security Log</span>
          </button>
          <div class="nav-section">Diagnostics</div>
          <a href="/dns-json?name=cloudflare.com&type=A" target="_blank" class="nav-btn">
            <span class="nav-icon"><svg class="ic"><use href="#ic-bolt"/></svg></span>
            <span>Test DoH</span>
            <span class="nav-tag">DNS</span>
          </a>
          <a href="/api/health" target="_blank" class="nav-btn">
            <span class="nav-icon"><svg class="ic"><use href="#ic-pulse"/></svg></span>
            <span>API Health</span>
            <span class="nav-tag">Live</span>
          </a>
          <div class="nav-section">Community</div>
          <a href="${APP_CONFIG.telegramChannel}" target="_blank" rel="noopener noreferrer" class="nav-btn">
            <span class="nav-icon"><svg class="ic"><use href="#ic-send"/></svg></span>
            <span>Telegram</span>
            <span class="nav-tag">News</span>
          </a>
        </nav>
      </div>

      <div class="sidebar-footer">
        <div class="sidebar-status-pill">
          <div class="sidebar-status-dot"></div>
          <div style="flex: 1; min-width: 0;">
            <div style="font-size: 12px; font-weight: 700; color: var(--theme-text-primary); line-height: 1.2;">System Online</div>
            <div style="font-size: 10.5px; color: var(--theme-text-muted); margin-top: 1px;">Tunnel engine running</div>
          </div>
          <span class="badge badge-mint" style="font-size: 10px; padding: 2px 6px;">Active</span>
        </div>

        <a href="/panel/logout" class="btn btn-secondary btn-sm" style="width: 100%; justify-content: space-between;">
          <span>Log out</span>
          <span><svg class="ic"><use href="#ic-logout"/></svg></span>
        </a>
      </div>
    </aside>

    <!-- Transparent Main Canvas (NO giant enclosing frosted slab) -->
    <main class="app-main">
      <!-- Persistent Compact Header Bar -->
      <header class="app-header">
        <div class="header-left">
          <button type="button" class="mobile-nav-toggle" onclick="toggleSidebar()" aria-label="Toggle Navigation"><svg class="ic"><use href="#ic-menu"/></svg></button>
          <div class="header-icon-box">
            <span id="page-icon"><svg class="ic"><use href="#ic-chart"/></svg></span>
          </div>
          <div>
            <h1 id="page-heading" style="font-size: 16.5px; margin-bottom: 2px;">System Dashboard</h1>
            <p id="page-subheading" style="color: var(--theme-text-muted); font-size: 12px; font-weight: 600;">Pastel proxy command center &amp; live tunnel stats</p>
          </div>
        </div>

        <div class="header-right">
          <button type="button" class="theme-btn" id="ppxThemeBtn" title="تغییر تم"></button>
          <button type="button" id="headerUpdateBtn" class="btn btn-secondary btn-sm" onclick="openPanelUpdate()" title="Panel version and updates"><svg class="ic"><use href="#ic-up"/></svg> v${APP_CONFIG.version}</button>
          <button type="button" class="btn btn-secondary btn-sm rtl-toggle-btn" onclick="toggleRtl()">RTL \u21C4</button>
          <span class="badge badge-mint">\u25CF Sockets Engine Online</span>
          <span class="badge badge-sky" style="max-width: 130px; overflow: hidden; text-overflow: ellipsis;">${escapeHtml(options.host)}</span>
        </div>
      </header>

      ${defaultPasswordBanner}
      ${flashAlert}

      <!-- ====================================================================
           TAB 1: DASHBOARD (PRIMARY ACTION CARD + QUICK TILES + LIVE DOH)
           ==================================================================== -->
      <section id="tab-overview" class="tab-pane ${initialTab === "overview" ? "active" : ""}"><div class="empty">در حال بارگذاری…</div></section>
      <section id="tab-inbounds" class="tab-pane ${initialTab === "inbounds" ? "active" : ""}"></section>
      <section id="tab-clients" class="tab-pane ${initialTab === "clients" ? "active" : ""}"></section>
      <section id="tab-subset" class="tab-pane ${initialTab === "subset" ? "active" : ""}"></section>
      <section id="tab-legacy" class="tab-pane ${initialTab === "legacy" ? "active" : ""}">
        
        <!-- Primary Feature Card (Level 1 Status Card) -->
        <div class="card card-primary" style="margin-bottom: 16px;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
            <div>
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
                <span style="font-size: 22px;"><svg class="ic"><use href="#ic-logo"/></svg></span>
                <h2 style="font-size: 18px;">Dual-Protocol Proxy</h2>
              </div>
              <p style="color: var(--theme-text-muted); font-size: 12.5px;">VLESS &amp; Trojan tunneling over WebSocket</p>
            </div>
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
              ${warpBadge}
              ${chainBadge}
              <span class="badge ${settings.fragmentEnabled ? "badge-mint" : "badge-lavender"}">Fragment ${settings.fragmentEnabled ? "ON" : "OFF"}</span>
            </div>
          </div>

          <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px; margin-bottom: 14px;">
            <label class="form-label" style="font-size: 11.5px; margin-bottom: 4px;">Primary Tunnel Endpoint (WSS)</label>
            <div class="copy-wrapper">
              <input type="text" readonly class="form-control code-input" value="${wsProxyEndpoint}" />
              <div class="copy-actions">
                <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${wsProxyEndpoint}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy Endpoint</button>
              </div>
            </div>
          </div>

          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; font-size: 12px;">
            <div style="background: var(--theme-surface-soft); padding: 8px 12px; border-radius: 10px; border: 1px solid var(--theme-border);">
              <span style="color: var(--theme-text-muted);">VLESS UUID:</span>
              <div style="font-family: 'JetBrains Mono', monospace; font-weight: 700; overflow: hidden; text-overflow: ellipsis; color: var(--theme-primary);">${settings.vlessUuid}</div>
            </div>
            <div style="background: var(--theme-surface-soft); padding: 8px 12px; border-radius: 10px; border: 1px solid var(--theme-border);">
              <span style="color: var(--theme-text-muted);">Trojan Pass:</span>
              <div style="font-family: 'JetBrains Mono', monospace; font-weight: 700; overflow: hidden; text-overflow: ellipsis; color: var(--theme-secondary);">${settings.trojanPassword}</div>
            </div>
            <div style="background: var(--theme-surface-soft); padding: 8px 12px; border-radius: 10px; border: 1px solid var(--theme-border);">
              <span style="color: var(--theme-text-muted);">Clean IP:</span>
              <div style="font-family: 'JetBrains Mono', monospace; font-weight: 700; color: var(--theme-accent);">${settings.proxyIp || "(Default Domain)"}</div>
            </div>
            <div style="background: var(--theme-surface-soft); padding: 8px 12px; border-radius: 10px; border: 1px solid var(--theme-border);">
              <span style="color: var(--theme-text-muted);">Routing Preset:</span>
              <div style="font-weight: 700; color: var(--theme-text-primary); text-transform: uppercase;">${settings.routingPreset}</div>
            </div>
          </div>
        </div>

        <!-- Quick Action Tiles Grid (Level 2) -->
        <div class="quick-action-grid">
          <div class="action-tile" onclick="switchTab('warp')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-bolt"/></svg></div>
            <div class="action-tile-text">
              <h4>WARP Engine</h4>
              <p>${hasWarp ? "Active &bull; Amnezia noise" : "Configure Keys"}</p>
            </div>
          </div>

          <div class="action-tile" onclick="copyToClipboard('${subUrls.vless}')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-copy"/></svg></div>
            <div class="action-tile-text">
              <h4>Copy VLESS</h4>
              <p>v2rayN &amp; Nekobox</p>
            </div>
          </div>

          <div class="action-tile" onclick="copyToClipboard('${subUrls.clash}')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-link"/></svg></div>
            <div class="action-tile-text">
              <h4>Copy Clash</h4>
              <p>Clash.Meta / Mihomo</p>
            </div>
          </div>

          <div class="action-tile" onclick="copyToClipboard('${subUrls.singbox}')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-box"/></svg></div>
            <div class="action-tile-text">
              <h4>Copy Sing-box</h4>
              <p>Sing-box 1.9+ JSON</p>
            </div>
          </div>

          <div class="action-tile" onclick="switchTab('dns')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-globe"/></svg></div>
            <div class="action-tile-text">
              <h4>DoH Resolver</h4>
              <p>Real-time DNS &amp; RTT</p>
            </div>
          </div>

          <div class="action-tile" onclick="switchTab('protocols')">
            <div class="action-tile-icon"><svg class="ic"><use href="#ic-shield"/></svg></div>
            <div class="action-tile-text">
              <h4>Protocols</h4>
              <p>UUID &amp; Clean IP</p>
            </div>
          </div>
        </div>

        <!-- 2-Column Grid: Live DoH Query Resolver + Notice -->
        <div class="grid-2col" style="margin-bottom: 16px;">
          <!-- Live DoH Query Resolver Widget -->
          <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-bolt"/></svg></span>
                <span>Live DoH Resolver</span>
              </div>
              <span class="badge badge-sky">RFC 8484 / JSON</span>
            </div>
            <p class="card-desc">Query upstream DNS latency &amp; resolve domains directly from Cloudflare edge.</p>

            <div style="display: flex; gap: 8px; margin-bottom: 10px; flex-wrap: wrap;">
              <input type="text" id="dohTestDomain" class="form-control code-input" value="cloudflare.com" placeholder="e.g. google.com" style="flex: 2; min-width: 140px;" />
              <select id="dohTestType" class="form-control code-input" style="flex: 1; min-width: 80px;">
                <option value="A" selected>A</option>
                <option value="AAAA">AAAA</option>
                <option value="CNAME">CNAME</option>
                <option value="TXT">TXT</option>
                <option value="NS">NS</option>
                <option value="MX">MX</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm" onclick="runDohTest()" style="height: 38px; padding: 0 14px;">
                <span><svg class="ic"><use href="#ic-bolt"/></svg> Resolve</span>
              </button>
            </div>

            <div id="dohTestResult" style="display: none; background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 10px; padding: 10px 12px; margin-top: 8px; font-size: 12px;"></div>
          </div>

          <!-- Client Connectivity Guidance Notice -->
          <div class="card" style="border-inline-start: 4px solid var(--theme-primary);">
            <div class="card-title">
              <span><svg class="ic"><use href="#ic-bulb"/></svg></span>
              <span>Client Testing Notice</span>
            </div>
            <p class="card-desc" style="margin-bottom: 10px;">
              <strong>v2rayN latency ping delay can show -1:</strong> GUI clients attempt synthetic ICMP/TCP probes that Cloudflare Workers terminate. Always verify real traffic by opening websites or streaming video through the proxy.
            </p>
            <div style="background: var(--theme-surface-strong); padding: 10px 12px; border-radius: 10px; border: 1px solid var(--theme-border); font-size: 12px; display: flex; justify-content: space-between; align-items: center;">
              <span>Upstream DoH Gateway:</span>
              <code style="font-family: 'JetBrains Mono', monospace; color: var(--theme-primary); font-size: 11.5px;">${settings.dnsDoH}</code>
            </div>
          </div>
        </div>

        <!-- Live Client Subscriptions & Services Table -->
        <div class="card">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
            <div class="card-title" style="margin-bottom: 0;">
              <span><svg class="ic"><use href="#ic-link"/></svg></span>
              <span>Live Client Subscription Profiles</span>
            </div>
            <span class="badge badge-mint">\u25CF All Feeds Active</span>
          </div>

          <div style="overflow-x: auto;">
            <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 13px;">
              <thead>
                <tr style="border-bottom: 1.5px solid var(--theme-border); color: var(--theme-text-muted); font-family: 'Quicksand', sans-serif;">
                  <th style="padding: 8px 10px;">Service</th>
                  <th style="padding: 8px 10px;">Recommended Client</th>
                  <th style="padding: 8px 10px;">Status / Features</th>
                  <th style="padding: 8px 10px; text-align: right;">Action</th>
                </tr>
              </thead>
              <tbody>
                <tr style="border-bottom: 1px solid var(--theme-border);">
                  <td style="padding: 10px; font-weight: 700;">VLESS Share Link</td>
                  <td style="padding: 10px;"><span class="badge badge-lavender">v2rayN, Nekobox</span></td>
                  <td style="padding: 10px;"><span class="badge badge-sky">${settings.fragmentEnabled ? "Fragment Ready" : "Standard WS"}</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.vless}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
                <tr style="border-bottom: 1px solid var(--theme-border);">
                  <td style="padding: 10px; font-weight: 700;">Trojan Share Link</td>
                  <td style="padding: 10px;"><span class="badge badge-sakura">Shadowrocket</span></td>
                  <td style="padding: 10px;"><span class="badge badge-mint">TLS + WS</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.trojan}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
                <tr style="border-bottom: 1px solid var(--theme-border);">
                  <td style="padding: 10px; font-weight: 700;">Clash.Meta / Mihomo</td>
                  <td style="padding: 10px;"><span class="badge badge-sky">Clash Verge, Flclash</span></td>
                  <td style="padding: 10px;"><span class="badge badge-lavender">${settings.routingPreset}${settings.chainEnabled ? " + Chain" : ""}</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.clash}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
                <tr style="border-bottom: 1px solid var(--theme-border);">
                  <td style="padding: 10px; font-weight: 700;">Sing-box 1.9+ JSON</td>
                  <td style="padding: 10px;"><span class="badge badge-mint">Sing-box (Win, iOS, Android)</span></td>
                  <td style="padding: 10px;"><span class="badge badge-lavender">Outbounds &amp; Detour</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.singbox}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
                <tr style="border-bottom: 1px solid var(--theme-border);">
                  <td style="padding: 10px; font-weight: 700;">WireGuard / AmneziaWG</td>
                  <td style="padding: 10px;"><span class="badge badge-sky">WireGuard / Amnezia</span></td>
                  <td style="padding: 10px;"><span class="badge ${hasWarp ? "badge-mint" : "badge-lavender"}">${hasWarp ? "Keys Active" : "Not Set"}</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.amnezia}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
                <tr>
                  <td style="padding: 10px; font-weight: 700;">Private DoH Gateway</td>
                  <td style="padding: 10px;"><span class="badge badge-sky">Any Browser / Client</span></td>
                  <td style="padding: 10px;"><span class="badge badge-mint">RFC 8484 Wireformat</span></td>
                  <td style="padding: 10px; text-align: right;">
                    <button type="button" class="btn btn-sm btn-secondary" onclick="copyToClipboard('${subUrls.doh}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

      </section>

      <!-- ====================================================================
           TAB 2: WARP (WARP PRO & AMNEZIA NOISE ENGINE)
           ==================================================================== -->
      <section id="tab-warp" class="tab-pane ${initialTab === "warp" ? "active" : ""}">
        
        <!-- Primary WARP Action Card -->
        <div class="card card-primary" style="margin-bottom: 16px;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; flex-wrap: wrap; gap: 10px;">
            <div>
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
                <span style="font-size: 22px;"><svg class="ic"><use href="#ic-bolt"/></svg></span>
                <h2 style="font-size: 18px;">Cloudflare WARP &amp; AmneziaWG Engine</h2>
              </div>
              <p style="color: var(--theme-text-muted); font-size: 12.5px;">Register a genuine Cloudflare WARP device account, retrieve WireGuard X25519 keypair, client IPv4, IPv6, and reserved bytes.</p>
            </div>
            ${warpBadge}
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 16px;">
            <div style="font-size: 12.5px;">
              <strong>Status:</strong> ${hasWarp ? `Configured &bull; Reserved: <code>[${settings.warpReserved || "None"}]</code>` : "No keys configured yet"}
            </div>
            <form action="/panel/settings/warp/generate" method="POST" style="margin: 0;">
              <button type="submit" class="btn btn-primary" onclick="return confirm('Register a genuine Cloudflare Warp account and generate WireGuard credentials?')">
                <span><svg class="ic"><use href="#ic-bolt"/></svg> ${hasWarp ? "Regenerate WARP Account" : "Generate WARP Account"}</span>
              </button>
            </form>
          </div>
        </div>

        <form action="/panel/settings/protocols" method="POST">
          <div class="grid-2col" style="margin-bottom: 16px;">
            <!-- Left Card: WireGuard Base Config -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-key"/></svg></span>
                <span>WireGuard Core Configuration</span>
              </div>
              <p class="card-desc">Standard WireGuard client configuration parameters for Warp.</p>

              <div class="form-group">
                <label class="form-label" for="warpPrivateKey">Warp Private Key</label>
                <input type="password" id="warpPrivateKey" name="warpPrivateKey" class="form-control code-input" value="${settings.warpPrivateKey}" placeholder="WireGuard private key" />
              </div>

              <div class="form-group">
                <label class="form-label" for="warpPeerPublicKey">Warp Peer Public Key</label>
                <input type="text" id="warpPeerPublicKey" name="warpPeerPublicKey" class="form-control code-input" value="${settings.warpPeerPublicKey}" placeholder="bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" />
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 14px;">
                <div>
                  <label class="form-label" for="warpIPv6">Client IPv6 Address</label>
                  <input type="text" id="warpIPv6" name="warpIPv6" class="form-control code-input" value="${settings.warpIPv6}" placeholder="2606:4700:110:..." />
                </div>
                <div>
                  <label class="form-label" for="warpReserved">Reserved Bytes [a,b,c]</label>
                  <input type="text" id="warpReserved" name="warpReserved" class="form-control code-input" value="${settings.warpReserved}" placeholder="[12, 34, 56]" />
                </div>
              </div>

              <div style="display: flex; gap: 8px;">
                <a href="${subUrls.warp}" target="_blank" class="btn btn-secondary btn-sm" style="flex: 1;"><svg class="ic"><use href="#ic-download"/></svg> Download .conf</a>
                <button type="button" class="btn btn-secondary btn-sm" onclick="copyToClipboard('${subUrls.warp}')" style="flex: 1;"><svg class="ic"><use href="#ic-copy"/></svg> Copy URL</button>
              </div>
            </div>

            <!-- Right Card: AmneziaWG Noise Engine -->
            <div class="card">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <div class="card-title" style="margin-bottom: 0;">
                  <span><svg class="ic"><use href="#ic-alert"/></svg></span>
                  <span>AmneziaWG Obfuscation &amp; Noise</span>
                </div>
                <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; font-size: 12px; font-weight: 700; color: var(--theme-primary);">
                  <input type="checkbox" name="warpProEnabled" ${settings.warpProEnabled ? "checked" : ""} style="accent-color: var(--theme-primary); width: 16px; height: 16px;" />
                  <span>Enable Pro</span>
                </label>
              </div>
              <p class="card-desc">Injects AmneziaWG junk packets and custom packet headers to bypass Deep Packet Inspection (DPI).</p>

              <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; margin-bottom: 10px;">
                <div>
                  <label class="form-label" style="font-size: 11px;">Version</label>
                  <input type="text" name="warpAmneziaVersion" class="form-control code-input" value="${settings.warpAmneziaVersion || "2"}" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">S1 (Init)</label>
                  <input type="text" name="warpAmneziaS1" class="form-control code-input" value="${settings.warpAmneziaS1 || "15"}" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">S2 (Resp)</label>
                  <input type="text" name="warpAmneziaS2" class="form-control code-input" value="${settings.warpAmneziaS2 || "25"}" />
                </div>
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 8px; margin-bottom: 10px;">
                <div>
                  <label class="form-label" style="font-size: 11px;">Jc (Count)</label>
                  <input type="text" name="warpNoiseCount" class="form-control code-input" value="${settings.warpNoiseCount}" placeholder="5" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Jmin</label>
                  <input type="text" name="warpNoiseMin" class="form-control code-input" value="${settings.warpNoiseMin}" placeholder="10" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Jmax</label>
                  <input type="text" name="warpNoiseMax" class="form-control code-input" value="${settings.warpNoiseMax}" placeholder="50" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Delay ms</label>
                  <input type="text" name="warpNoiseDelay" class="form-control code-input" value="${settings.warpNoiseDelay}" placeholder="20" />
                </div>
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 8px; margin-bottom: 14px;">
                <div>
                  <label class="form-label" style="font-size: 11px;">H1</label>
                  <input type="text" name="warpAmneziaH1" class="form-control code-input" value="${settings.warpAmneziaH1}" placeholder="1" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">H2</label>
                  <input type="text" name="warpAmneziaH2" class="form-control code-input" value="${settings.warpAmneziaH2}" placeholder="2" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">H3</label>
                  <input type="text" name="warpAmneziaH3" class="form-control code-input" value="${settings.warpAmneziaH3}" placeholder="3" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">H4</label>
                  <input type="text" name="warpAmneziaH4" class="form-control code-input" value="${settings.warpAmneziaH4}" placeholder="4" />
                </div>
              </div>

              <div style="display: flex; gap: 8px;">
                <a href="${subUrls.amnezia}" target="_blank" class="btn btn-secondary btn-sm" style="flex: 1;"><svg class="ic"><use href="#ic-download"/></svg> Download AWG</a>
                <button type="button" class="btn btn-secondary btn-sm" onclick="copyToClipboard('${subUrls.amnezia}')" style="flex: 1;"><svg class="ic"><use href="#ic-copy"/></svg> Copy AWG</button>
              </div>
            </div>
          </div>

          <button type="submit" class="btn btn-primary" style="width: 100%; height: 42px;">
            <span>Save WARP &amp; Noise Configuration to KV</span>
            <span><svg class="ic"><use href="#ic-sparkle"/></svg></span>
          </button>
        </form>

      </section>

      <!-- ====================================================================
           TAB 3: SUBSCRIPTIONS (GRID OF COMPACT CARDS + QR MODAL)
           ==================================================================== -->
      <section id="tab-subscriptions" class="tab-pane ${initialTab === "subscriptions" ? "active" : ""}">
${renderSubscriptionUi({ main: subUrls.xray, singbox: subUrls.singbox, clash: subUrls.clash, xrayJson: subUrls.xrayJson, vless: subUrls.vless, trojan: subUrls.trojan })}
<details class="adv"><summary>Advanced options</summary>
        
        <div class="card" style="margin-bottom: 16px;">
          <div class="card-title">
            <span><svg class="ic"><use href="#ic-link"/></svg></span>
            <span>Live Subscription Links &amp; Client Feeds</span>
          </div>
          <p class="card-desc">Token-gated client configurations with active proxy routes and fragment parameters.</p>

          <div style="display: flex; flex-direction: column; gap: 12px;">
            
            <div class="glass-card" style="padding:16px">
              <strong>All configured protocols \u2014 Sing-box 1.14+</strong>
              <p>VLESS, Trojan and configured WARP, plus provisioned ShadowTLS, Shadowsocks, Hysteria2, TUIC and AnyTLS in one profile. OpenVPN and AmneziaWG use their separate client downloads below.</p>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="https://${options.host}/sub/all?token=${encodeURIComponent(settings.subToken)}" />
                <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('https://${options.host}/sub/all?token=${encodeURIComponent(settings.subToken)}')">Copy all-protocol profile</button>
              </div>
            </div>
            <div class="glass-card" style="padding:16px">
              <strong>VLESS + Trojan + Shadowsocks \u2014 combined subscription</strong>
              <p>Use this link for all three panel protocols. Shadowsocks uses WebSocket/TLS with v2ray-plugin support.</p>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.xray}" />
                <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.xray}')">Copy combined subscription</button>
              </div>
            </div>
            <!-- VLESS Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">VLESS Direct Feed</strong>
                <span class="badge badge-lavender">v2rayN / Nekobox</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.vless}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.vless}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('VLESS Subscription', '${subUrls.vless}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.vless}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- Trojan Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">Trojan Direct Feed</strong>
                <span class="badge badge-sakura">Shadowrocket</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.trojan}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.trojan}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Trojan Subscription', '${subUrls.trojan}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.trojan}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- Clash Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">Clash.Meta / Mihomo (YAML)</strong>
                <span class="badge badge-sky">Clash Verge / Mihomo</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.clash}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.clash}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Clash.Meta YAML Profile', '${subUrls.clash}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.clash}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- Sing-box Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">Sing-box 1.14+ Config (JSON)</strong>
                <span class="badge badge-mint">Sing-box Client</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.singbox}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.singbox}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Sing-box Remote Config', '${subUrls.singbox}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.singbox}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- Xray Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">Xray Client Configuration (JSON)</strong>
                <span class="badge badge-sky">Xray / v2rayN Core</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.xrayJson}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.xrayJson}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Xray Client JSON', '${subUrls.xrayJson}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.xrayJson}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- Native protocol subscriptions -->
            <div class="glass-card" style="padding:16px">
              <strong>Native connections</strong>
              <p>ShadowTLS, Shadowsocks, Hysteria2, TUIC and AnyTLS require the native server deployment. Downloads return a configuration error until provisioned.</p>
              <a class="btn btn-secondary btn-sm" href="/sub/native?token=${encodeURIComponent(settings.subToken)}">Download native Sing-box connections</a>
            </div>
            <!-- OpenVPN Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;"><svg class="ic"><use href="#ic-shield"/></svg> OpenVPN Client Profile (.ovpn)</strong>
                <span class="badge badge-mint">Native OpenVPN server required</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.openvpn}" />
                <div class="copy-actions">
                  <a href="${subUrls.openvpn}" download="parsproxy.ovpn" class="btn btn-primary btn-sm"><svg class="ic"><use href="#ic-download"/></svg> Download .ovpn</a>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="copyToClipboard('${subUrls.openvpn}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy Link</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('OpenVPN Configuration', '${subUrls.openvpn}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                </div>
              </div>
            </div>

            <!-- Shadowsocks (SS) Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;"><svg class="ic"><use href="#ic-key"/></svg> Shadowsocks (SS) Feed</strong>
                <span class="badge badge-sakura">WebSocket/TLS \xB7 TCP</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.ss}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.ss}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Shadowsocks Subscription', '${subUrls.ss}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="${subUrls.ss}" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-eye"/></svg> Preview</a>
                </div>
              </div>
            </div>

            <!-- DoH Sub -->
            <div style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 12px 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="font-size: 13.5px;">Private DNS-over-HTTPS Endpoint</strong>
                <span class="badge badge-sky">RFC 8484 + JSON</span>
              </div>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${subUrls.doh}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-primary btn-sm" onclick="copyToClipboard('${subUrls.doh}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <button type="button" class="btn btn-secondary btn-sm" onclick="showQrModal('Private DoH Gateway', '${subUrls.doh}')"><svg class="ic"><use href="#ic-qr"/></svg> QR</button>
                  <a href="/dns-json?name=cloudflare.com&type=A" target="_blank" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-bolt"/></svg> Test</a>
                </div>
              </div>
            </div>

          </div>
        </div>

      </details>
      </section>

      <!-- ====================================================================
           TAB 4: PROTOCOLS (COMPACT 2-COLUMN DASHBOARD GRID)
           ==================================================================== -->
      <section id="tab-protocols" class="tab-pane ${initialTab === "protocols" ? "active" : ""}">
        
        <form action="/panel/settings/protocols" method="POST">
          <div class="grid-2col" style="margin-bottom: 16px;">
            
            <!-- Card 1: Inbound Transport & Client Credentials -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-lock"/></svg></span>
                <span>Inbound Transport &amp; Credentials</span>
              </div>
              <p class="card-desc">WebSocket proxy credentials for VLESS and Trojan client authentications.</p>

              <div class="form-group">
                <label class="form-label" for="vlessUuid">VLESS User UUID</label>
                <div class="copy-wrapper">
                  <input type="text" id="vlessUuid" name="vlessUuid" class="form-control code-input" value="${settings.vlessUuid}" required />
                  <div class="copy-actions">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="generateRandomUuid()"><svg class="ic"><use href="#ic-dice"/></svg> Gen</button>
                  </div>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label" for="trojanPassword">Trojan Client Password</label>
                <div class="copy-wrapper">
                  <input type="text" id="trojanPassword" name="trojanPassword" class="form-control code-input" value="${settings.trojanPassword}" required />
                  <div class="copy-actions">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="generateRandomPassword()"><svg class="ic"><use href="#ic-dice"/></svg> Gen</button>
                  </div>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label" for="proxyPath">WebSocket Proxy Path</label>
                <input type="text" id="proxyPath" name="proxyPath" class="form-control code-input" value="${settings.proxyPath}" required placeholder="/pars-ws" />
                <div style="font-size: 11px; color: var(--theme-text-muted); margin-top: 3px;">Your tunnel path (legacy /bk-ws and /wd-ws are also accepted).</div>
              </div>

              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="subToken">Subscription Token</label>
                <div class="copy-wrapper">
                  <input type="text" id="subToken" name="subToken" class="form-control code-input" value="${settings.subToken}" required />
                  <div class="copy-actions">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="generateRandomToken()"><svg class="ic"><use href="#ic-dice"/></svg> Gen</button>
                  </div>
                </div>
              </div>
            </div>

            <!-- Card 2: Network, Clean IP & Listening Mode -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-globe"/></svg></span>
                <span>Network &amp; Preferred Addresses</span>
              </div>
              <p class="card-desc">Clean CDN IPs for fronting and local area network sharing configurations.</p>

              <div class="form-group">
                <label class="form-label" for="proxyIp">Clean IP / Preferred Address (Optional)</label>
                <input type="text" id="proxyIp" name="proxyIp" class="form-control code-input" value="${settings.proxyIp}" placeholder="e.g. 104.16.1.1 (leave empty for worker default)" />
                <div style="display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px;">
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('')">Default</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('104.16.1.1')">104.16.1.1</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('104.19.241.93')">104.19.241.93</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('172.67.180.1')">172.67.180.1</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('162.159.138.6')">162.159.138.6</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('188.114.97.6')">188.114.97.6</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 11px; padding: 2px 8px; height: 26px;" onclick="setCleanIp('2a06:98c1:3121::7')">2a06:98c1:3121::7 (IPv6)</button>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label" for="relayIp">Relay for Cloudflare-hosted Sites (ProxyIP)</label>
                <input type="text" id="relayIp" name="relayIp" class="form-control code-input" value="${escapeHtml(settings.relayIp)}" placeholder="e.g. proxyip.example.com or 1.2.3.4:443" />
                <p class="card-desc" style="margin: 6px 0 0;">Workers cannot open sockets to Cloudflare IPs, so sites behind Cloudflare CDN fail on a direct dial. When that happens the Worker retries through this non-Cloudflare relay. Port defaults to the target port. Ignored while an upstream chain is enabled.</p>
              </div>

              <div class="form-group">
                <label class="form-label" for="nat64Prefixes">NAT64 Prefixes (used when no relay is set)</label>
                <input type="text" id="nat64Prefixes" name="nat64Prefixes" class="form-control code-input" value="${escapeHtml(settings.nat64Prefixes.join(", "))}" placeholder="${DEFAULT_NAT64_PREFIXES}" />
                <p class="card-desc" style="margin: 6px 0 0;">With no relay, Cloudflare-hosted sites are reached through a public NAT64 gateway: the site's IPv4 is embedded in one of these IPv6 prefixes. Works out of the box; replace the list if these gateways stop answering. Clear it to disable.</p>
              </div>

              <div class="form-group">
                <label class="form-label" for="dnsDoH">Underlying DoH Upstream URL</label>
                <input type="text" id="dnsDoH" name="dnsDoH" class="form-control code-input" value="${settings.dnsDoH}" placeholder="https://cloudflare-dns.com/dns-query" />
              </div>

              <div class="setting-group" style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 12px; padding: 10px 14px;">
                <div class="setting-row" style="padding: 0;">
                  <div class="setting-label-col">
                    <div class="setting-title">Allow LAN Sharing</div>
                    <div class="setting-subtitle">Listen on 0.0.0.0 to allow devices on your local network to route through this client.</div>
                  </div>
                  <div class="setting-control-col">
                    <input type="checkbox" id="allowLANConnection" name="allowLANConnection" ${settings.allowLANConnection ? "checked" : ""} style="accent-color: var(--theme-primary); width: 18px; height: 18px; cursor: pointer;" />
                  </div>
                </div>
              </div>

            </div>

            <!-- Card 3: Domain Fronting & SNI Decoupling -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-mask"/></svg></span>
                <span>Domain Fronting &amp; SNI Camouflage</span>
              </div>
              <p class="card-desc">Decouple TLS SNI from HTTP Host header to bypass deep packet inspection filters.</p>

              <div class="setting-group" style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 10px; padding: 8px 12px; margin-bottom: 12px;">
                <div class="setting-row" style="padding: 0;">
                  <div class="setting-label-col">
                    <div class="setting-title" style="font-size: 13px;">Enable Domain Fronting</div>
                    <div class="setting-subtitle" style="font-size: 11px;">Generate fronted nodes in subscriptions with camouflage SNI.</div>
                  </div>
                  <div class="setting-control-col">
                    <input type="checkbox" id="domainFrontingEnabled" name="domainFrontingEnabled" ${settings.domainFrontingEnabled ? "checked" : ""} style="accent-color: var(--theme-primary); width: 18px; height: 18px; cursor: pointer;" />
                  </div>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label" for="frontingSni">Camouflage Fronting SNI</label>
                <input type="text" id="frontingSni" name="frontingSni" class="form-control code-input" value="${settings.frontingSni || "cdnjs.cloudflare.com"}" placeholder="e.g. cdnjs.cloudflare.com, speedtest.net" />
                <div style="display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap;">
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 10.5px; padding: 2px 6px;" onclick="document.getElementById('frontingSni').value='cdnjs.cloudflare.com'">cdnjs</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 10.5px; padding: 2px 6px;" onclick="document.getElementById('frontingSni').value='speedtest.net'">speedtest</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 10.5px; padding: 2px 6px;" onclick="document.getElementById('frontingSni').value='zoom.us'">zoom</button>
                  <button type="button" class="btn btn-sm btn-secondary" style="font-size: 10.5px; padding: 2px 6px;" onclick="document.getElementById('frontingSni').value='investors.cloudflare.com'">cloudflare</button>
                </div>
              </div>

              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="frontingHost">Target Worker Host Header (Optional)</label>
                <input type="text" id="frontingHost" name="frontingHost" class="form-control code-input" value="${settings.frontingHost || ""}" placeholder="Leave empty for current host: ${escapeHtml(options.host)}" />
              </div>
            </div>

            <!-- Card 4: Static IP Pool Management -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-pin"/></svg></span>
                <span>Static Clean IP Pool</span>
              </div>
              <p class="card-desc">Configured static IPs will generate separate dedicated node entries in subscriptions.</p>

              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="staticIpList">Static / Anycast IP List (Comma or space separated)</label>
                <textarea id="staticIpList" name="staticIpList" class="form-control code-input" rows="4" placeholder="104.16.1.1, 104.19.241.93, 172.67.180.1, 162.159.138.6" style="resize: vertical; font-size: 12px;">${settings.staticIpList || ""}</textarea>
                <div style="font-size: 11px; color: var(--theme-text-muted); margin-top: 4px;">
                  <svg class="ic"><use href="#ic-bulb"/></svg> Each IP will be added as a distinct selectable node in Clash, Sing-box, and VLESS subscriptions.
                </div>
              </div>
            </div>

            <div class="card">
              <div class="card-title">Shadowsocks over WebSocket/TLS</div>
              <p class="card-desc">Included alongside VLESS and Trojan in combined feeds. Requires v2ray-plugin in URI clients; Xray JSON and Sing-box exports configure the transport.</p>
              <label><input type="checkbox" name="ssEnabled" ${settings.ssEnabled ? "checked" : ""} /> Enable Shadowsocks</label>
              <label class="form-label">Cipher</label>
              <select class="form-control" name="ssMethod">${SS_METHODS.map((method) => `<option value="${method}" ${settings.ssMethod === method ? "selected" : ""}>${method}</option>`).join("")}</select>
              <label class="form-label">Password</label>
              <input type="password" class="form-control" name="ssPassword" value="${settings.ssPassword.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")}" />
            </div>
            <div class="card">
              <div class="card-title">Native protocol servers</div>
              <p class="card-desc">Shadowsocks, ShadowTLS, AnyTLS, Hysteria2, TUIC and OpenVPN use the native deployment. Manage their credentials in that deployment and download client profiles from Subscriptions.</p>
              <a class="btn btn-secondary" href="/panel/settings/subscriptions">Open native subscriptions</a>
            </div>
            <!-- Card 6: XHTTP, HTTP Upgrade & AnyTLS Engine -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-bolt"/></svg></span>
                <span>Experimental HTTP streaming &amp; client TLS</span>
              </div>
              <p class="card-desc">Raw VLESS/Trojan HTTP streaming is experimental and is not Xray split-HTTP. Use WebSocket subscriptions for client compatibility.</p>

              <div class="setting-group" style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 10px; padding: 8px 12px; margin-bottom: 10px;">
                <div class="setting-row" style="padding: 0;">
                  <div class="setting-label-col">
                    <div class="setting-title" style="font-size: 13px;">Enable experimental HTTP streaming</div>
                    <div class="setting-subtitle" style="font-size: 11px;">HTTP/2 &amp; HTTP/3 streaming chunked body proxying.</div>
                  </div>
                  <div class="setting-control-col">
                    <input type="checkbox" id="xhttpEnabled" name="xhttpEnabled" ${settings.xhttpEnabled ? "checked" : ""} style="accent-color: var(--theme-primary); width: 18px; height: 18px; cursor: pointer;" />
                  </div>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label" for="xhttpPath">HTTP Streaming Endpoint Path</label>
                <input type="text" id="xhttpPath" name="xhttpPath" class="form-control code-input" value="${settings.xhttpPath || "/pars-xhttp"}" placeholder="/bk-xhttp" />
              </div>

              <div class="form-group">
                <label class="form-label" for="anytlsFingerprint">TLS Client Fingerprint</label>
                <select id="anytlsFingerprint" name="anytlsFingerprint" class="form-control code-input">
                  <option value="chrome" ${settings.anytlsFingerprint === "chrome" ? "selected" : ""}>Chrome (Default - Highest Compatibility)</option>
                  <option value="firefox" ${settings.anytlsFingerprint === "firefox" ? "selected" : ""}>Firefox</option>
                  <option value="safari" ${settings.anytlsFingerprint === "safari" ? "selected" : ""}>Safari / iOS</option>
                  <option value="edge" ${settings.anytlsFingerprint === "edge" ? "selected" : ""}>Edge</option>
                  <option value="randomized" ${settings.anytlsFingerprint === "randomized" ? "selected" : ""}>Randomized Chameleon</option>
                </select>
              </div>

              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="anytlsAlpn">TLS ALPN Negotiation</label>
                <input type="text" id="anytlsAlpn" name="anytlsAlpn" class="form-control code-input" value="${settings.anytlsAlpn || "h2,http/1.1"}" placeholder="h2,http/1.1" />
              </div>
            </div>

          </div>

          <button type="submit" class="btn btn-primary" style="width: 100%; height: 42px;">
            <span>Save Protocol &amp; Inbound Settings to KV</span>
            <span><svg class="ic"><use href="#ic-sparkle"/></svg></span>
          </button>
        </form>

      </section>

      <!-- ====================================================================
           TAB 5: DNS SETTINGS (UPSTREAM DOH SELECTOR & TESTER)
           ==================================================================== -->
      <section id="tab-dns" class="tab-pane ${initialTab === "dns" ? "active" : ""}">
        ${dnsControls(settings.clientDns)}
        
        <div class="grid-2col" style="margin-bottom: 16px;">
          <!-- Upstream Provider Selector -->
          <div class="card">
            <div class="card-title">
              <span><svg class="ic"><use href="#ic-globe"/></svg></span>
              <span>Upstream DoH Provider &amp; Custom DNS Server</span>
            </div>
            <p class="card-desc">Select primary upstream DNS-over-HTTPS resolver or configure an arbitrary private DoH / DNS endpoint.</p>

            <form action="/panel/settings/protocols" method="POST">
            <div class="form-group" style="margin-bottom: 14px;">
              <label class="form-label" for="dnsCustom">Custom DoH / DNS Upstream URL (Optional)</label>
              <input type="text" id="dnsCustom" name="dnsCustom" class="form-control code-input" value="${settings.dnsCustom || ""}" placeholder="e.g. https://dns.adguard-dns.com/dns-query or https://dns.alidns.com/dns-query" />
              <div style="font-size: 11px; color: var(--theme-text-muted); margin-top: 4px;">
                <svg class="ic"><use href="#ic-bulb"/></svg> Overrides the primary upstream for /dns-query and /dns-json. Client subscriptions use it when their resolver is set to panel.
              </div>
            </div>

              <div class="form-group">
                <label class="form-label" for="dnsDoHMain">Primary Upstream DoH URL</label>
                <input type="text" id="dnsDoHMain" name="dnsDoH" class="form-control code-input" value="${settings.dnsDoH}" />
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 14px;">
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://cloudflare-dns.com/dns-query')">Cloudflare (Default)</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://dns.google/dns-query')">Google (8.8.8.8)</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://dns.adguard-dns.com/dns-query')">AdGuard (AdBlock)</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://dns.quad9.net/dns-query')">Quad9 (Security)</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://dns.mullvad.net/dns-query')">Mullvad (Privacy)</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="setDohUpstream('https://freedns.controld.com/p0')">ControlD</button>
              </div>

              <button type="submit" class="btn btn-primary btn-sm" style="width: 100%; height: 38px;">
                <span>Save DNS Provider to KV</span>
                <span><svg class="ic"><use href="#ic-sparkle"/></svg></span>
              </button>
            </form>
          </div>

          <!-- Live DNS Benchmark & Resolver -->
          <div class="card">
            <div class="card-title">
              <span><svg class="ic"><use href="#ic-bolt"/></svg></span>
              <span>Live DoH Query Tester</span>
            </div>
            <p class="card-desc">Direct RFC 8484 round-trip latency &amp; record verification tool.</p>

            <div style="display: flex; gap: 8px; margin-bottom: 10px; flex-wrap: wrap;">
              <input type="text" id="dnsPageTestDomain" class="form-control code-input" value="cloudflare.com" placeholder="e.g. google.com" style="flex: 2; min-width: 140px;" />
              <select id="dnsPageTestType" class="form-control code-input" style="flex: 1; min-width: 80px;">
                <option value="A" selected>A</option>
                <option value="AAAA">AAAA</option>
                <option value="CNAME">CNAME</option>
                <option value="TXT">TXT</option>
                <option value="NS">NS</option>
                <option value="MX">MX</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm" onclick="runCustomDohTest('dnsPageTestDomain', 'dnsPageTestType', 'dnsPageTestResult')" style="height: 38px; padding: 0 14px;">
                <span><svg class="ic"><use href="#ic-bolt"/></svg> Resolve</span>
              </button>
            </div>

            <div id="dnsPageTestResult" style="background: var(--theme-surface-strong); border: 1px solid var(--theme-border); border-radius: 10px; padding: 10px 12px; font-size: 12px; min-height: 80px;">
              <span style="color: var(--theme-text-muted);">Enter a domain and click Resolve to benchmark upstream DNS latency.</span>
            </div>
          </div>
        </div>

      </section>

      <!-- ====================================================================
           TAB 6: ROUTING & CHAIN (PRESETS, FRAGMENT, SOCKS/HTTP CHAIN)
           ==================================================================== -->
      <section id="tab-routing" class="tab-pane ${initialTab === "routing" ? "active" : ""}">
        
        <form action="/panel/settings/protocols" method="POST">
          <div class="grid-2col" style="margin-bottom: 16px;">
            
            <!-- Card 1: Subscription Routing Presets -->
            <div class="card">
              <div class="card-title">
                <span><svg class="ic"><use href="#ic-route"/></svg></span>
                <span>Subscription Routing Presets</span>
              </div>
              <p class="card-desc">Injected into Clash.Meta, Sing-box, and Xray subscription configs.</p>

              <div class="form-group">
                <label class="form-label" for="routingPreset">Active Preset</label>
                <select id="routingPreset" name="routingPreset" class="form-control">
                  <option value="off" ${settings.routingPreset === "off" ? "selected" : ""}>Off (Default &bull; Route all traffic via Proxy)</option>
                  <option value="bypass-iran" ${settings.routingPreset === "bypass-iran" ? "selected" : ""}>Bypass Iran (GEOIP/Geosite IR &amp; .ir direct)</option>
                  <option value="bypass-russia" ${settings.routingPreset === "bypass-russia" ? "selected" : ""}>Bypass Russia (GEOIP/Geosite RU &amp; .ru/.su/.\u0440\u0444 direct)</option>
                  <option value="bypass-iran-russia" ${settings.routingPreset === "bypass-iran-russia" ? "selected" : ""}>Bypass Iran + Russia</option>
                  <option value="bypass-cn" ${settings.routingPreset === "bypass-cn" ? "selected" : ""}>Bypass China (GEOIP/Geosite CN &amp; .cn direct)</option>
                  <option value="block-ads" ${settings.routingPreset === "block-ads" ? "selected" : ""}>Block Ads &amp; Malicious Trackers</option>
                </select>
              </div>

              <!-- TLS Fragment Settings -->
              <div style="margin-top: 18px; padding-top: 14px; border-top: 1px dashed var(--theme-border);">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                  <strong style="font-size: 13.5px;">Client-Side TLS Fragmentation</strong>
                  <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; font-size: 12px; font-weight: 700; color: var(--theme-primary);">
                    <input type="checkbox" name="fragmentEnabled" ${settings.fragmentEnabled ? "checked" : ""} style="accent-color: var(--theme-primary); width: 16px; height: 16px;" />
                    <span>Enable</span>
                  </label>
                </div>
                <p style="color: var(--theme-text-muted); font-size: 11.5px; margin-bottom: 10px;">Splits ClientHello TLS packets for DPI evasion in v2rayN and Nekobox.</p>

                <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px;">
                  <div>
                    <label class="form-label" style="font-size: 11px;">Packets</label>
                    <input type="text" name="fragmentPackets" class="form-control code-input" value="${settings.fragmentPackets}" placeholder="tlshello" />
                  </div>
                  <div>
                    <label class="form-label" style="font-size: 11px;">Length</label>
                    <input type="text" name="fragmentLength" class="form-control code-input" value="${settings.fragmentLength}" placeholder="100-200" />
                  </div>
                  <div>
                    <label class="form-label" style="font-size: 11px;">Interval ms</label>
                    <input type="text" name="fragmentInterval" class="form-control code-input" value="${settings.fragmentInterval}" placeholder="10-20" />
                  </div>
                </div>
              </div>

              <!-- Firewall bypass: client TLS for v2ray links and Xray JSON -->
              <div style="margin-top: 18px; padding-top: 14px; border-top: 1px dashed var(--theme-border);">
                <strong style="font-size: 13.5px;">Firewall Bypass (Client TLS)</strong>
                <p style="color: var(--theme-text-muted); font-size: 11.5px; margin: 6px 0 10px;">Applied to VLESS/Trojan share links and Xray JSON. Pick your firewall, not your SIM: some MCI SIMs sit behind the Irancell firewall and vice versa. A preset only fills the fields below; change any of them, then save. For several addresses use the Static IP Pool. F&amp;F needs Xray-core 26.9 or newer (older cores reject the mask), and a final mask replaces the fragment settings above. In the client app keep ALPN at http/1.1: offering h2 breaks WebSocket through Cloudflare.</p>
                <div class="form-group">
                  <label class="form-label" for="tlsPreset" style="font-size: 11px;">Preset</label>
                  <select id="tlsPreset" class="form-control" onchange="applyTlsPreset(this.value)">
                    <option value="">Custom (current values)</option>
                    ${Object.entries(TLS_PRESETS).map(([id, p]) => `<option value="${id}">${escapeHtml(p.label)}${p.address ? ` (${p.address})` : ""}</option>`).join("")}
                  </select>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px;">
                  <div>
                    <label class="form-label" for="tlsAddress" style="font-size: 11px;">Address (Clean IP)</label>
                    <input type="text" id="tlsAddress" name="proxyIp" list="tlsAddressList" class="form-control code-input" value="${escapeHtml(settings.proxyIp)}" placeholder="empty = worker domain" />
                    <datalist id="tlsAddressList">
                      <option value="188.114.97.6"></option><option value="2a06:98c1:3121::7"></option>
                    </datalist>
                  </div>
                  <div>
                    <label class="form-label" for="tlsFingerprint" style="font-size: 11px;">Fingerprint</label>
                    <select id="tlsFingerprint" name="tlsFingerprint" class="form-control code-input">
                      ${TLS_FINGERPRINTS.map((fp) => `<option value="${fp}" ${settings.tlsFingerprint === fp ? "selected" : ""}>${fp}</option>`).join("")}
                    </select>
                  </div>
                </div>
                <div class="form-group" style="margin-top: 8px;">
                  <label class="form-label" for="echConfigList" style="font-size: 11px;">echConfigList</label>
                  <input type="text" id="echConfigList" name="echConfigList" list="echLookupList" class="form-control code-input" value="${escapeHtml(settings.echConfigList)}" placeholder="cloudflare-ech.com+udp://1.1.1.1 (empty = off)" />
                  <datalist id="echLookupList">
                    <option value="cloudflare-ech.com+udp://1.1.1.1"></option><option value="cloudflare-ech.com+udp://8.8.8.8"></option><option value="cloudflare-ech.com+https://${options.host}/dns-query"></option>
                  </datalist>
                  <div style="color: var(--theme-text-muted); font-size: 11px; margin-top: 4px;">The client fetches Cloudflare's ECH key from this DNS server first. If ECH will not connect, try another one: 1.1.1.1 port 53 is blocked on some networks.</div>
                </div>
                <div class="form-group">
                  <label class="form-label" for="finalMask" style="font-size: 11px;">finalMask (JSON)</label>
                  <textarea id="finalMask" name="finalMask" class="form-control code-input" rows="3" placeholder="empty = off" style="resize: vertical; font-size: 11px;">${escapeHtml(settings.finalMask)}</textarea>
                </div>
                <div class="form-group" style="margin-bottom: 0;">
                  <label class="form-label" for="cipherSuites" style="font-size: 11px;">cipherSuites</label>
                  <textarea id="cipherSuites" name="cipherSuites" class="form-control code-input" rows="2" placeholder="empty = client default" style="resize: vertical; font-size: 11px;">${escapeHtml(settings.cipherSuites)}</textarea>
                </div>
              </div>
            </div>

            <!-- Card 2: Dual-Layer Chain Proxy -->
            <div class="card">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <div class="card-title" style="margin-bottom: 0;">
                  <span><svg class="ic"><use href="#ic-link"/></svg></span>
                  <span>Dual-Layer Chain Proxy</span>
                </div>
                <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; font-size: 12px; font-weight: 700; color: var(--theme-secondary);">
                  <input type="checkbox" name="chainEnabled" ${settings.chainEnabled ? "checked" : ""} style="accent-color: var(--theme-secondary); width: 16px; height: 16px;" />
                  <span>Enable Chain</span>
                </label>
              </div>
              <p class="card-desc">Worker forwards site traffic through your external HTTP/SOCKS5 exit. Test that the exit can access your target sites. Client subscriptions connect to the Worker normally; upstream credentials stay on the server.</p>

              <div style="display: grid; grid-template-columns: 1fr 2fr 1fr; gap: 8px; margin-bottom: 10px;">
                <div>
                  <label class="form-label" style="font-size: 11px;">Type</label>
                  <select name="chainType" class="form-control code-input">
                    <option value="socks" ${settings.chainType === "socks" ? "selected" : ""}>SOCKS5</option>
                    <option value="http" ${settings.chainType === "http" ? "selected" : ""}>HTTP</option>
                  </select>
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Upstream Address</label>
                  <input type="text" name="chainAddress" class="form-control code-input" value="${escapeHtml(settings.chainAddress)}" placeholder="proxy.example.com" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Port</label>
                  <input type="number" name="chainPort" class="form-control code-input" value="${settings.chainPort}" placeholder="1080" />
                </div>
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px;">
                <div>
                  <label class="form-label" style="font-size: 11px;">Auth (Optional)</label>
                  <input type="text" name="chainAuth" class="form-control code-input" value="${escapeHtml(settings.chainAuth)}" placeholder="user:pass" />
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px;">Security</label>
                  <select name="chainSecurity" class="form-control code-input">
                    <option value="none" ${settings.chainSecurity === "none" ? "selected" : ""}>None</option>
                    <option value="tls" ${settings.chainSecurity === "tls" ? "selected" : ""}>TLS (HTTPS proxy / SOCKS over TLS)</option>
                  </select>
                </div>
              </div>
              <p class="card-desc" style="margin: 0;">Saving with the chain enabled runs a live test through the upstream and reports the result. While enabled, proxy traffic never falls back to a direct connection.</p>
            </div>

          </div>

          <button type="submit" class="btn btn-primary" style="width: 100%; height: 42px;">
            <span>Save Routing &amp; Chain Rules to KV</span>
            <span><svg class="ic"><use href="#ic-sparkle"/></svg></span>
          </button>
        </form>

      </section>

      <!-- ====================================================================
           TAB 7: SETTINGS (PASSWORD, P2P SYNC, APPEARANCE)
           ==================================================================== -->
      <section id="tab-logs" class="tab-pane ${initialTab === "logs" ? "active" : ""}">
        <div class="grid-2col" style="margin-bottom: 16px; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));">
          <div class="card"><div class="card-desc" style="margin:0">Failed logins (24h)</div><div id="sl-fail" style="font-size:26px;font-weight:800">-</div></div>
          <div class="card"><div class="card-desc" style="margin:0">Blocked attempts (24h)</div><div id="sl-block" style="font-size:26px;font-weight:800">-</div></div>
          <div class="card"><div class="card-desc" style="margin:0">Successful logins (24h)</div><div id="sl-ok" style="font-size:26px;font-weight:800">-</div></div>
          <div class="card"><div class="card-desc" style="margin:0">Unique IPs (24h)</div><div id="sl-ips" style="font-size:26px;font-weight:800">-</div></div>
        </div>
        <div class="card">
          <div class="card-title"><span><svg class="ic"><use href="#ic-shield"/></svg></span><span>Security events</span></div>
          <p class="card-desc">Logins, password changes, setting changes, update actions and unauthorized subscription access. After 5 wrong passwords from one IP, login is blocked for 15 minutes. Kept in KV (latest 300 events).</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
            <select id="sl-filter" class="form-control" style="width:auto" onchange="renderSecLog()">
              <option value="all">All levels</option><option value="info">Info</option><option value="warn">Warning</option><option value="critical">Critical</option>
            </select>
            <button type="button" class="btn btn-secondary btn-sm" onclick="loadSecLog()">Refresh</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="exportSecLog()">Export CSV</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="clearSecLog()">Clear</button>
          </div>
          <div style="overflow-x:auto">
            <table style="width:100%;border-collapse:collapse;font-size:12.5px;min-width:620px">
              <thead><tr style="text-align:start;color:var(--theme-text-muted)"><th style="padding:8px 6px;text-align:start">Time</th><th style="text-align:start">Level</th><th style="text-align:start">Event</th><th style="text-align:start">IP</th><th style="text-align:start">Details</th></tr></thead>
              <tbody id="sl-body"><tr><td colspan="5" style="padding:16px;text-align:center">Loading...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="tab-settings" class="tab-pane ${initialTab === "settings" ? "active" : ""}">
        
        <div class="grid-2col" style="margin-bottom: 16px;">
          <!-- Password Card -->
          <div class="card">
            <div class="card-title">
              <span><svg class="ic"><use href="#ic-key"/></svg></span>
              <span>Change Administrator Password</span>
            </div>
            <p class="card-desc">Updates your master dashboard password stored securely in Cloudflare KV.</p>

            <form action="/panel/settings/password" method="POST">
              <div class="form-group">
                <label class="form-label" for="currentPassword">Current Password</label>
                <input type="password" id="currentPassword" name="currentPassword" class="form-control" required placeholder="Current password" />
              </div>

              <div class="form-group">
                <label class="form-label" for="newPassword">New Password</label>
                <input type="password" id="newPassword" name="newPassword" class="form-control" required minlength="8" placeholder="Min 8 characters" />
              </div>

              <div class="form-group">
                <label class="form-label" for="confirmPassword">Confirm New Password</label>
                <input type="password" id="confirmPassword" name="confirmPassword" class="form-control" required minlength="8" placeholder="Repeat new password" />
              </div>

              <button type="submit" class="btn btn-primary" style="width: 100%; height: 40px; margin-top: 4px;">
                <span>Update Password in KV</span>
                <span><svg class="ic"><use href="#ic-lock"/></svg></span>
              </button>
            </form>
          </div>

          <!-- Node Share P2P Peer Sync -->
          <div class="card">
            <div class="card-title">
              <span><svg class="ic"><use href="#ic-refresh"/></svg></span>
              <span>Node Share (Peer Sync)</span>
            </div>
            <p class="card-desc">Safely exchange routing, DoH, and chain settings with other Pars Proxy instances.</p>

            <div class="form-group">
              <label class="form-label">Node Share Secret Token</label>
              <div class="copy-wrapper">
                <input type="text" readonly class="form-control code-input" value="${settings.nodeShareToken}" />
                <div class="copy-actions">
                  <button type="button" class="btn btn-secondary btn-sm" onclick="copyToClipboard('${settings.nodeShareToken}')"><svg class="ic"><use href="#ic-copy"/></svg> Copy</button>
                  <form action="/panel/settings/nodeshare/regen" method="POST" style="margin: 0;">
                    <button type="submit" class="btn btn-secondary btn-sm"><svg class="ic"><use href="#ic-dice"/></svg> Regen</button>
                  </form>
                </div>
              </div>
            </div>

            <div style="margin-top: 14px; padding-top: 12px; border-top: 1px dashed var(--theme-border);">
              <label class="form-label">Import Pars Proxy JSON Configuration</label>
              <textarea id="importJsonText" class="form-control code-input" rows="3" placeholder='Paste {"settings": {...}} exported from another Pars Proxy node'></textarea>
              <button type="button" class="btn btn-secondary btn-sm" style="width: 100%; height: 36px; margin-top: 8px;" onclick="importNodeConfig()">
                <span>Merge Configuration into KV</span>
                <span><svg class="ic"><use href="#ic-download"/></svg></span>
              </button>
            </div>
          </div>
        </div>

        <!-- Panel Update -->
        <div class="card" id="panelUpdateCard" style="margin-bottom: 16px;">
          <div class="card-title">
            <span><svg class="ic"><use href="#ic-up"/></svg></span>
            <span>Panel Update</span>
          </div>
          <p class="card-desc">Installed <b>v${APP_CONFIG.version}</b> &bull; Latest <b id="updateLatest">checking&hellip;</b></p>
          <div id="updateForm" hidden>
            <div class="grid-2col">
              <div class="form-group">
                <label class="form-label" for="updateScript">Worker name</label>
                <input type="text" id="updateScript" class="form-control code-input" placeholder="my-panel-worker" autocomplete="off" />
              </div>
              <div class="form-group" id="updateTokenGroup">
                <label class="form-label" for="updateToken">Cloudflare API token</label>
                <input type="password" id="updateToken" class="form-control code-input" placeholder="Edit Cloudflare Workers token" autocomplete="off" />
              </div>
            </div>
            <p class="card-desc" id="updateTokenHelp">Create the token at <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">dash.cloudflare.com &rarr; API Tokens</a> with the &ldquo;Edit Cloudflare Workers&rdquo; template. It is used for this update only and never stored. Set it as the <code>CF_API_TOKEN</code> secret to skip this field. Your KV data, secrets and settings are kept.</p>
          </div>
          <button type="button" id="updateBtn" class="btn btn-primary" style="width: 100%; height: 40px;" onclick="panelUpdateAction()">
            <span id="updateBtnLabel">Check for updates</span>
            <span><svg class="ic"><use href="#ic-rocket"/></svg></span>
          </button>
          <p class="card-desc" style="margin: 10px 0 0;"><span id="updateStatus"></span> <a id="updateNotes" href="https://github.com/imatixofficel/pars-proxy/releases" target="_blank" rel="noopener" hidden>Release notes</a></p>
        </div>

        <!-- Appearance & Theme Selector Card -->
        <div class="card">
          <div class="card-title">
            <span><svg class="ic"><use href="#ic-palette"/></svg></span>
            <span>Aesthetic Themes &amp; Wallpaper Engine</span>
          </div>
          <p class="card-desc">10 dynamically coordinated visual atmospheres with adaptive light and dark glass surfaces.</p>

          <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
            <select class="form-control theme-selector-dropdown" onchange="setParsTheme(this.value)" style="flex: 2; min-width: 200px;">
              <option value="theme-1">ماه آبی</option>
              <option value="theme-2">معبد بنفش</option>
              <option value="theme-3">غروب آمتیست</option>
              <option value="theme-4">اتاق سرخ</option>
            </select>
            <button type="button" class="btn btn-primary" onclick="randomizeParsTheme()" style="flex: 1; min-width: 160px;">
              <span><svg class="ic"><use href="#ic-dice"/></svg> Randomize Theme</span>
            </button>
          </div>
        </div>

      </section>

    </main>
  </div>

  <script>
    var SEC_EVENTS = [];
    var SEC_LABELS = { login_ok: 'Login successful', login_fail: 'Failed login', login_blocked: 'Login blocked', logout: 'Logout', setup: 'Admin password created', pw_change: 'Password changed', pw_change_fail: 'Password change failed', settings_change: 'Settings changed', update_action: 'Update action', sub_unauthorized: 'Unauthorized subscription access', session_invalid: 'Invalid session', log_cleared: 'Log cleared', captcha_fail: 'Wrong captcha' };
    var SEC_COLORS = { info: 'badge-mint', warn: 'badge-amber', critical: 'badge-sakura' };
    function secEsc(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; }); }
    function loadSecLog() {
      fetch('/panel/logs/data', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (d) {
        SEC_EVENTS = d.events || [];
        var since = Date.now() - 864e5, ips = {}, f = 0, b = 0, o = 0;
        SEC_EVENTS.forEach(function (e) {
          if (e.t < since) return;
          ips[e.ip] = 1;
          if (e.type === 'login_fail') f++;
          if (e.type === 'login_blocked') b++;
          if (e.type === 'login_ok') o++;
        });
        document.getElementById('sl-fail').textContent = f;
        document.getElementById('sl-block').textContent = b;
        document.getElementById('sl-ok').textContent = o;
        document.getElementById('sl-ips').textContent = Object.keys(ips).length;
        renderSecLog();
      }).catch(function () {
        document.getElementById('sl-body').innerHTML = '<tr><td colspan="5" style="padding:16px;text-align:center">Could not load the log.</td></tr>';
      });
    }
    function renderSecLog() {
      var lv = document.getElementById('sl-filter').value;
      var rows = SEC_EVENTS.filter(function (e) { return lv === 'all' || e.sev === lv; }).map(function (e) {
        return '<tr style="border-top:1px solid var(--theme-border)">' +
          '<td style="padding:8px 6px;white-space:nowrap">' + secEsc(new Date(e.t).toLocaleString()) + '</td>' +
          '<td><span class="badge ' + (SEC_COLORS[e.sev] || 'badge-sky') + '">' + secEsc(e.sev) + '</span></td>' +
          '<td>' + secEsc(SEC_LABELS[e.type] || e.type) + '</td>' +
          '<td style="font-family:monospace;direction:ltr;white-space:nowrap">' + secEsc(e.ip) + (e.cc ? ' (' + secEsc(e.cc) + ')' : '') + '</td>' +
          '<td style="color:var(--theme-text-muted)" title="' + secEsc(e.ua) + '">' + secEsc(e.d) + '</td></tr>';
      });
      document.getElementById('sl-body').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="5" style="padding:16px;text-align:center">No events.</td></tr>';
    }
    function exportSecLog() {
      var q = function (v) { return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; };
      var lines = ['time,level,event,ip,country,path,details,user_agent'].concat(SEC_EVENTS.map(function (e) {
        return [new Date(e.t).toISOString(), e.sev, e.type, e.ip, e.cc, e.path, e.d, e.ua].map(q).join(',');
      }));
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([lines.join('\\n')], { type: 'text/csv' }));
      a.download = 'pars-proxy-security-log.csv';
      a.click();
    }
    function clearSecLog() {
      if (!confirm('Clear the whole security log?')) return;
      fetch('/panel/logs/clear', { method: 'POST', credentials: 'same-origin', headers: { 'X-Requested-With': 'pars' } }).then(loadSecLog);
    }
    function switchTab(tabName) {
      document.querySelectorAll('.tab-pane').forEach(el => {
        el.style.display = 'none';
        el.classList.remove('active');
      });
      document.querySelectorAll('.nav-btn').forEach(el => el.classList.remove('active'));

      const targetPane = document.getElementById('tab-' + tabName);
      const targetNav = document.getElementById('nav-' + tabName);
      
      if (targetPane) {
        targetPane.style.display = 'block';
        targetPane.classList.add('active');
      }
      if (targetNav) targetNav.classList.add('active');
      if (tabName === 'logs' && typeof loadSecLog === 'function') loadSecLog();
      if (window.PPX_UI) window.PPX_UI.onTab(tabName);

      const headings = {
        overview: { icon: '<svg class="ic"><use href="#ic-chart"/></svg>', title: 'نمای کلی', sub: 'وضعیت زنده‌ی سرور، ترافیک و کاربران' },
        inbounds: { icon: '<svg class="ic"><use href="#ic-server"/></svg>', title: 'اینباندها', sub: 'مسیرها و پروتکل‌های اتصال این سرور' },
        clients: { icon: '<svg class="ic"><use href="#ic-users"/></svg>', title: 'کاربران', sub: 'حجم، انقضا و اشتراک هر کاربر' },
        subset: { icon: '<svg class="ic"><use href="#ic-link"/></svg>', title: 'تنظیمات اشتراک', sub: 'نام‌گذاری، اعلان، آدرس لینک‌ها و پشتیبان‌گیری' },
        legacy: { icon: '<svg class="ic"><use href="#ic-bolt"/></svg>', title: 'ابزارها و DoH', sub: 'تست DoH و دسترسی سریع' },
        warp: { icon: '<svg class="ic"><use href="#ic-bolt"/></svg>', title: 'WARP & Amnezia Noise Engine', sub: 'WireGuard credentials, reserved bytes & junk packet obfuscation' },
        subscriptions: { icon: '<svg class="ic"><use href="#ic-link"/></svg>', title: 'Client Subscriptions & Feeds', sub: 'Live VLESS, Trojan, Clash.Meta, Sing-box & DoH feeds' },
        protocols: { icon: '<svg class="ic"><use href="#ic-shield"/></svg>', title: 'Proxy Protocols & Inbound', sub: 'UUID credentials, clean IP fronting & local listening rules' },
        dns: { icon: '<svg class="ic"><use href="#ic-globe"/></svg>', title: 'DNS Gateway & Upstream Resolver', sub: 'Manage upstream DoH endpoints & test real-time query latency' },
        routing: { icon: '<svg class="ic"><use href="#ic-route"/></svg>', title: 'Routing Presets & Chain Proxy', sub: 'Geo-bypass rules, TLS ClientHello fragmentation & upstream chaining' },
        logs: { icon: '<svg class="ic"><use href="#ic-log"/></svg>', title: 'Security Log', sub: 'Logins, blocked attempts, password and setting changes' },
        settings: { icon: '<svg class="ic"><use href="#ic-gear"/></svg>', title: 'System & Security Settings', sub: 'Administrator KV password, Node Share P2P sync & themes' }
      };

      if (headings[tabName]) {
        const iconEl = document.getElementById('page-icon');
        if (iconEl) iconEl.innerHTML = headings[tabName].icon;
        document.getElementById('page-heading').innerText = headings[tabName].title;
        document.getElementById('page-subheading').innerText = headings[tabName].sub;
      }

      window.location.hash = tabName;
      closeSidebar();
    }

    function generateRandomUuid() {
      if (crypto && crypto.randomUUID) {
        const el = document.getElementById('vlessUuid');
        if (el) el.value = crypto.randomUUID();
        showToast('Generated new UUID!');
      }
    }

    function generateRandomPassword() {
      const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
      let res = "wd_";
      const arr = new Uint8Array(16);
      crypto.getRandomValues(arr);
      for (let i = 0; i < 16; i++) {
        res += chars[arr[i] % chars.length];
      }
      const el = document.getElementById('trojanPassword');
      if (el) el.value = res;
      showToast('Generated new Trojan password!');
    }

    function generateRandomToken() {
      const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
      let res = "";
      const arr = new Uint8Array(16);
      crypto.getRandomValues(arr);
      for (let i = 0; i < 16; i++) {
        res += chars[arr[i] % chars.length];
      }
      const el = document.getElementById('subToken');
      if (el) el.value = res;
      showToast('Generated new Sub token!');
    }

    async function runCustomDohTest(domainInputId, typeInputId, resultBoxId) {
      const domain = document.getElementById(domainInputId).value.trim();
      const type = document.getElementById(typeInputId).value;
      const resBox = document.getElementById(resultBoxId);
      if (!domain) {
        showToast('Please enter a domain to resolve!');
        return;
      }
      resBox.style.display = 'block';
      resBox.innerHTML = '<div style="color: var(--theme-text-muted); font-size: 12px;">Resolving ' + domain + ' (' + type + ')...</div>';

      const startTime = performance.now();
      try {
        const response = await fetch('/dns-json?name=' + encodeURIComponent(domain) + '&type=' + encodeURIComponent(type));
        const duration = Math.round(performance.now() - startTime);
        if (!response.ok) {
          throw new Error('HTTP ' + response.status + ' ' + response.statusText);
        }
        const data = await response.json();

        let answersHtml = '';
        if (data.Answer && Array.isArray(data.Answer) && data.Answer.length > 0) {
          answersHtml = '<table style="width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 6px;">' +
            '<thead><tr style="border-bottom: 1px solid var(--theme-border); color: var(--theme-text-muted);">' +
            '<th style="padding: 3px 6px; text-align: left;">Name</th>' +
            '<th style="padding: 3px 6px; text-align: left;">Type</th>' +
            '<th style="padding: 3px 6px; text-align: left;">TTL</th>' +
            '<th style="padding: 3px 6px; text-align: left;">Data</th>' +
            '</tr></thead><tbody>';
          data.Answer.forEach(ans => {
            answersHtml += '<tr style="border-bottom: 1px dashed var(--theme-border); font-family: var(--font-mono);">' +
              '<td style="padding: 4px 6px;">' + (ans.name || '') + '</td>' +
              '<td style="padding: 4px 6px;"><span class="badge badge-sky" style="font-size: 10px;">' + (ans.type || type) + '</span></td>' +
              '<td style="padding: 4px 6px;">' + (ans.TTL || '') + 's</td>' +
              '<td style="padding: 4px 6px; font-weight: 700; color: var(--theme-primary);">' + (ans.data || '') + '</td>' +
              '</tr>';
          });
          answersHtml += '</tbody></table>';
        } else {
          answersHtml = '<div style="margin-top: 6px; font-size: 11.5px; color: var(--theme-text-muted);">No Answer records returned (Status: ' + (data.Status === 0 ? 'NOERROR' : data.Status) + ')</div>';
        }

        resBox.innerHTML = 
          '<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">' +
            '<div style="display: flex; align-items: center; gap: 6px;">' +
              '<span class="badge badge-mint" style="font-size: 10px;">Status: ' + (data.Status === 0 ? 'NOERROR' : data.Status) + '</span>' +
              '<span style="font-size: 11.5px; color: var(--theme-text-muted);">Query: <strong>' + domain + '</strong></span>' +
            '</div>' +
            '<span class="badge badge-lavender" style="font-size: 10px;">RTT: ' + duration + ' ms</span>' +
          '</div>' + answersHtml;
      } catch (err) {
        resBox.innerHTML = '<div style="color: var(--theme-primary); font-size: 12px;">\u26A0\uFE0F Resolution error: ' + err.message + '</div>';
      }
    }

    function runDohTest() {
      runCustomDohTest('dohTestDomain', 'dohTestType', 'dohTestResult');
    }

    function setDohUpstream(url) {
      const el1 = document.getElementById('dnsDoH');
      const el2 = document.getElementById('dnsDoHMain');
      if (el1) el1.value = url;
      if (el2) el2.value = url;
      showToast('Selected DoH: ' + url);
    }

    const TLS_PRESETS = ${JSON.stringify(TLS_PRESETS)};
    function applyTlsPreset(id) {
      const preset = TLS_PRESETS[id];
      if (!preset) return;
      for (const field of ['tlsFingerprint', 'echConfigList', 'finalMask', 'cipherSuites']) document.getElementById(field).value = preset[field];
      if (preset.address) document.getElementById('tlsAddress').value = preset.address;
      showToast('Loaded ' + preset.label + '. Edit anything, then save.');
    }

    function setCleanIp(ip) {
      const el = document.getElementById('proxyIp');
      if (el) {
        el.value = ip;
        showToast(ip ? 'Selected Clean IP: ' + ip : 'Reset to default Worker host');
      }
    }

    let panelUpdateReady = false;
    function panelUpdateAction() {
      return panelUpdateReady ? applyPanelUpdate() : checkPanelUpdate();
    }
    function openPanelUpdate() {
      switchTab('settings');
      document.getElementById('panelUpdateCard').scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    async function checkPanelUpdate() {
      const status = document.getElementById('updateStatus');
      status.textContent = 'Checking GitHub for the latest release...';
      try {
        const r = await (await fetch('/panel/settings/update/check', { method: 'POST' })).json();
        if (!r.ok) throw new Error(r.error);
        document.getElementById('updateLatest').textContent = 'v' + r.latest;
        if (!r.updateAvailable) { status.textContent = 'You are on the latest version (checked just now).'; return; }
        const header = document.getElementById('headerUpdateBtn');
        header.textContent = 'Update v' + r.latest + ' available';
        header.className = 'btn btn-primary btn-sm';
        const notes = document.getElementById('updateNotes');
        notes.href = 'https://github.com/imatixofficel/pars-proxy/releases/tag/v' + r.latest;
        notes.hidden = false;
        if (!r.supported) { status.textContent = 'v' + r.latest + ' is available. ' + r.reason; return; }
        status.textContent = 'v' + r.latest + ' is available.';
        panelUpdateReady = true;
        document.getElementById('updateScript').value = r.scriptName || '';
        document.getElementById('updateTokenGroup').hidden = r.tokenConfigured;
        document.getElementById('updateTokenHelp').hidden = r.tokenConfigured;
        document.getElementById('updateBtnLabel').textContent = 'Update to v' + r.latest;
        document.getElementById('updateForm').hidden = false;
      } catch (err) {
        document.getElementById('updateLatest').textContent = 'unknown';
        status.textContent = 'Could not check for updates: ' + err.message;
      }
    }

    async function applyPanelUpdate() {
      const btn = document.getElementById('updateBtn');
      const status = document.getElementById('updateStatus');
      btn.disabled = true;
      status.textContent = 'Downloading and deploying, this takes about 15 seconds...';
      try {
        const r = await (await fetch('/panel/settings/update/apply', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: document.getElementById('updateToken').value, scriptName: document.getElementById('updateScript').value })
        })).json();
        if (!r.ok) throw new Error(r.error);
        document.getElementById('updateToken').value = '';
        if (!r.updated) { status.textContent = r.message; return; }
        status.textContent = r.message + ' Waiting for it to go live...';
        for (let i = 0; i < 20; i++) {
          await new Promise(done => setTimeout(done, 3000));
          const health = await fetch('/api/health', { cache: 'no-store' }).then(res => res.json()).catch(() => ({}));
          if (health.version === r.latest) {
            showToast('Updated to v' + r.latest + '! Reloading...');
            setTimeout(() => window.location.reload(), 1200);
            return;
          }
        }
        status.textContent = r.message + ' It can take a minute to reach every location; reload the page shortly.';
      } catch (err) {
        status.textContent = 'Update failed: ' + err.message;
        btn.disabled = false;
      }
    }

    async function importNodeConfig() {
      const jsonStr = document.getElementById('importJsonText').value.trim();
      if (!jsonStr) {
        showToast('Please paste JSON configuration first!');
        return;
      }
      try {
        const parsed = JSON.parse(jsonStr);
        const res = await fetch('/api/node/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(parsed)
        });
        const result = await res.json();
        if (res.ok) {
          showToast('Imported ' + result.importedCount + ' settings! Reloading...');
          setTimeout(() => window.location.reload(), 1200);
        } else {
          alert('Import failed: ' + (result.message || result.error));
        }
      } catch (err) {
        alert('Invalid JSON syntax: ' + err.message);
      }
    }

    // Restore tab from URL hash on load
    window.addEventListener('DOMContentLoaded', () => {
      checkPanelUpdate();
      const validTabs = ['overview', 'inbounds', 'clients', 'subset', 'legacy', 'warp', 'subscriptions', 'protocols', 'dns', 'routing', 'settings'];
      const hash = window.location.hash.replace('#', '');
      if (hash && validTabs.includes(hash)) {
        switchTab(hash);
      } else if ('${initialTab}' && validTabs.includes('${initialTab}')) {
        switchTab('${initialTab}');
      }
    });
  </script>
  `;
  return renderPageLayout({
    title: "Dashboard",
    content
  });
}
function x25519(scalarBytes, uBytes) {
  const k = new Uint8Array(scalarBytes);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  let u = 0n;
  for (let i = 0; i < 32; i++) {
    u |= BigInt(uBytes[i]) << BigInt(8 * i);
  }
  const x1 = u % P;
  let x2 = 1n, z2 = 0n;
  let x3 = u % P, z3 = 1n;
  let swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const byteIdx = t >> 3;
    const bitIdx = t & 7;
    const k_t = BigInt(k[byteIdx] >> bitIdx & 1);
    swap ^= k_t;
    if (swap === 1n) {
      let tmp = x2;
      x2 = x3;
      x3 = tmp;
      tmp = z2;
      z2 = z3;
      z3 = tmp;
    }
    swap = k_t;
    const A = (x2 + z2) % P;
    const AA = A * A % P;
    const B = (x2 - z2 + P) % P;
    const BB = B * B % P;
    const E = (AA - BB + P) % P;
    const C = (x3 + z3) % P;
    const D = (x3 - z3 + P) % P;
    const DA = D * A % P;
    const CB = C * B % P;
    const x3_new = (DA + CB) % P * ((DA + CB) % P) % P;
    const diff = (DA - CB + P) % P;
    const z3_new = x1 * (diff * diff % P) % P;
    const x2_new = AA * BB % P;
    const z2_new = E * ((AA + A24 * E % P) % P) % P;
    x2 = x2_new;
    z2 = z2_new;
    x3 = x3_new;
    z3 = z3_new;
  }
  if (swap === 1n) {
    let tmp = x2;
    x2 = x3;
    x3 = tmp;
    tmp = z2;
    z2 = z3;
    z3 = tmp;
  }
  function modPow(base, exp, mod) {
    let res = 1n;
    base = base % mod;
    while (exp > 0n) {
      if (exp & 1n)
        res = res * base % mod;
      base = base * base % mod;
      exp >>= 1n;
    }
    return res;
  }
  __name(modPow, "modPow");
  __name2(modPow, "modPow");
  const result = x2 * modPow(z2, P - 2n, P) % P;
  const out = new Uint8Array(32);
  let temp = result;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(temp & 0xffn);
    temp >>= 8n;
  }
  return out;
}
function bytesToBase64(bytes) {
  let binary = "";
  const len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}
function generateWireGuardKeyPair() {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  priv[0] &= 248;
  priv[31] &= 127;
  priv[31] |= 64;
  const baseU = new Uint8Array(32);
  baseU[0] = 9;
  const pub = x25519(priv, baseU);
  return {
    privateKey: bytesToBase64(priv),
    publicKey: bytesToBase64(pub)
  };
}
function parseReservedBytes(clientIdB64) {
  if (!clientIdB64)
    return "";
  try {
    const binary = atob(clientIdB64);
    const bytes = [];
    for (let i = 0; i < binary.length; i++) {
      bytes.push(binary.charCodeAt(i));
    }
    return bytes.join(", ");
  } catch {
    return clientIdB64;
  }
}
async function registerWarpAccount(env2) {
  const kv = getKV(env2);
  if (!kv) {
    throw new Error("KV binding (MKV) is required to persist Warp credentials.");
  }
  const { privateKey, publicKey } = generateWireGuardKeyPair();
  const payload = {
    key: publicKey,
    install_id: "",
    fcm_token: "",
    tos: (/* @__PURE__ */ new Date()).toISOString(),
    model: "PC",
    serial_number: "",
    locale: "en_US"
  };
  const response = await fetch("https://api.cloudflareclient.com/v0a2158/reg", {
    method: "POST",
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "User-Agent": "okhttp/3.12.1",
      "CF-Client-Version": "a-6.3-2158"
    },
    body: JSON.stringify(payload)
  });
  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    throw new Error(`Cloudflare Warp API registration failed (status ${response.status}): ${errText.slice(0, 150)}`);
  }
  const data = await response.json();
  if (!data || !data.config) {
    throw new Error("Invalid response received from Cloudflare Warp API: missing config.");
  }
  const ipv4 = data.config.interface?.addresses?.v4 || "172.16.0.2";
  const ipv6 = data.config.interface?.addresses?.v6 || "";
  const peerPublicKey = data.config.peers?.[0]?.public_key || "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  const endpoint = "162.159.192.1:2408";
  const reserved = parseReservedBytes(data.config.client_id);
  try {
    const items = [
      { key: KV_KEYS.warpPrivateKey, value: privateKey },
      { key: KV_KEYS.warpPeerPublicKey, value: peerPublicKey },
      ...ipv6 ? [{ key: KV_KEYS.warpIPv6, value: ipv6 }] : [],
      ...reserved ? [{ key: KV_KEYS.warpReserved, value: reserved }] : []
    ];
    for (const item of items) await kv.put(item.key, item.value);
    await settingsChanged(kv, items);
  } catch (putErr) {
    const isQuota = putErr?.message?.toLowerCase().includes("quota") || putErr?.message?.toLowerCase().includes("limit exceeded");
    if (isQuota) {
      throw new Error("KV write quota exceeded \u2014 try again after daily reset");
    }
    throw putErr;
  }
  return {
    ok: true,
    privateKey,
    publicKey,
    peerPublicKey,
    ipv4,
    ipv6,
    reserved,
    endpoint,
    accountId: data.id
  };
}
function generateRandomToken2(length = 24) {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let result = "";
  const randomValues = new Uint8Array(length);
  crypto.getRandomValues(randomValues);
  for (let i = 0; i < length; i++) {
    result += chars[randomValues[i] % chars.length];
  }
  return result;
}
var PP_TAG = " | برای خرید سرور @matixnet";
var UPDATE_REPO = "imatixofficel/pars-proxy";
function compareVersions(a, b) {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}
async function latestReleaseVersion() {
  const res = await fetch(`https://github.com/${UPDATE_REPO}/releases/latest`, { redirect: "manual", headers: { "User-Agent": "Pars Proxy-Panel" } });
  const tag2 = (res.headers.get("location") || "").match(/\/tag\/v?(\d+\.\d+\.\d+)$/);
  if (!tag2) throw new Error(`Could not read the latest release from GitHub (HTTP ${res.status}).`);
  return tag2[1];
}
function updateTarget(url, env2) {
  const base = { tokenConfigured: !!env2.CF_API_TOKEN };
  if (typeof navigator === "undefined" || navigator.userAgent !== "Cloudflare-Workers")
    return { ...base, supported: false, reason: "One-click update works on Cloudflare Workers. On this host, update with the deploy tool from the release zip." };
  if (url.hostname.endsWith(".pages.dev"))
    return { ...base, supported: false, reason: "Cloudflare Pages cannot replace its own code. Run the deploy script from the release zip and choose Cloudflare Pages." };
  return { ...base, supported: true, scriptName: url.hostname.endsWith(".workers.dev") ? url.hostname.split(".")[0] : "" };
}
async function handlePanelUpdate(request, env2, url) {
  if (request.headers.get("origin") !== url.origin) return Response.json({ ok: false, error: "Cross-origin request refused." }, { status: 403 });
  const target = updateTarget(url, env2);
  try {
    const current = APP_CONFIG.version;
    const latest = await latestReleaseVersion();
    const updateAvailable = compareVersions(latest, current) > 0;
    if (url.pathname === "/panel/settings/update/check") return Response.json({ ok: true, current, latest, updateAvailable, ...target });
    if (url.pathname !== "/panel/settings/update/apply") return Response.json({ ok: false, error: "Unknown update action." }, { status: 404 });
    if (!target.supported) throw new Error(target.reason);
    if (!updateAvailable) return Response.json({ ok: true, current, latest, updated: false, message: `Already on the latest version (v${current}).` });
    const body = await request.json().catch(() => ({}));
    const token = String(env2.CF_API_TOKEN || body.token || "").trim();
    const scriptName = String(body.scriptName || target.scriptName || "").trim();
    if (!token) throw new Error("Enter a Cloudflare API token created from the \u201CEdit Cloudflare Workers\u201D template.");
    if (!/^[a-z0-9][a-z0-9_-]{0,62}$/i.test(scriptName)) throw new Error("Enter this Worker's name exactly as the Cloudflare dashboard shows it.");
    const download = await fetch(`https://github.com/${UPDATE_REPO}/releases/download/v${latest}/worker-standalone.js`);
    if (!download.ok) throw new Error(`Could not download v${latest} from GitHub (HTTP ${download.status}).`);
    const code = await download.text();
    if (!code.includes(`version: "${latest}"`)) throw new Error(`The downloaded worker-standalone.js is not v${latest}; nothing was changed.`);
    const cf = async (path, init = {}) => {
      const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, { ...init, headers: { Authorization: `Bearer ${token}` } });
      return res.json().catch(() => ({ success: false, errors: [{ message: `Cloudflare API HTTP ${res.status}` }] }));
    };
    const cfError = (r) => (r.errors || []).map((e) => e.message).join("; ") || "unknown Cloudflare API error";
    const accounts = await cf("/accounts");
    if (!accounts.success) throw new Error(`Cloudflare rejected the token: ${cfError(accounts)}`);
    if (!accounts.result?.length) throw new Error("This token cannot see any account. Create it from the \u201CEdit Cloudflare Workers\u201D template.");
    for (const account of accounts.result) {
      const form = new FormData();
      form.append("metadata", JSON.stringify({ main_module: "worker.js" }));
      form.append("worker.js", new Blob([code], { type: "application/javascript+module" }), "worker.js");
      const result = await cf(`/accounts/${account.id}/workers/scripts/${encodeURIComponent(scriptName)}/content`, { method: "PUT", body: form });
      if (result.success) return Response.json({ ok: true, current, latest, updated: true, message: `Deployed v${latest} to ${scriptName}.` });
      if (!(result.errors || []).some((e) => e.code === 10007 || e.code === 7003)) throw new Error(`Cloudflare refused the update: ${cfError(result)}`);
    }
    throw new Error(`No Worker named "${scriptName}" in the account(s) this token can access.`);
  } catch (err) {
    return Response.json({ ok: false, error: err?.message || String(err), ...target }, { status: 502 });
  }
}
async function handlePanel(request, env2) {
  const url = new URL(request.url);
  const isConfigured = await hasConfiguredPassword(env2);
  if (!isConfigured) {
    return Response.redirect(`${url.origin}/panel/setup`, 302);
  }
  const cookies = parseCookies(request);
  const token = cookies[APP_CONFIG.cookieName];
  if (!token) {
    return Response.redirect(`${url.origin}/panel/login`, 302);
  }
  const session = await verifySessionToken(token, env2);
  if (!session) {
    await secLog(env2, request, "session_invalid", "warn", "Expired or invalid session cookie");
    return Response.redirect(
      `${url.origin}/panel/login?error=${encodeURIComponent("Session expired. Please log in again.")}`,
      302
    );
  }
  if (url.pathname === "/panel/logs/data") {
    return Response.json({ ok: true, events: await secLogRead(env2) }, { headers: { "Cache-Control": "no-store" } });
  }
  if (url.pathname === "/panel/logs/clear" && request.method === "POST") {
    if (request.headers.get("x-requested-with") !== "pars") return Response.json({ ok: false }, { status: 403 });
    await getKV(env2).put(SEC_LOG_KEY, "[]");
    await secLog(env2, request, "log_cleared", "warn", "Security log cleared");
    return Response.json({ ok: true });
  }
  let settings = await getOrInitSettings(env2);
  let flashMessage;
  if (url.searchParams.get("setup") === "success") {
    flashMessage = { type: "success", text: "Welcome to Pars Proxy Panel! Administrator password configured successfully." };
  }
  let initialTab = "overview";
  const pathname = url.pathname;
  if (request.method === "POST" && pathname.startsWith("/panel/settings/update/")) {
    if (pathname.endsWith("/apply")) await secLog(env2, request, "update_action", "critical", "Worker self-update applied");
    return handlePanelUpdate(request, env2, url);
  }
  const TAB_ROUTES = {
    protocols: "protocols",
    warp: "warp",
    subscriptions: "subscriptions",
    dns: "dns",
    routing: "routing",
    settings: "settings",
    overview: "overview",
    inbounds: "inbounds",
    clients: "clients",
    subset: "subset",
    legacy: "legacy",
    password: "settings",
    nodeshare: "settings",
    logs: "logs"
  };
  const lastSegment = pathname.split("/").filter(Boolean).pop() || "";
  if (TAB_ROUTES[lastSegment]) {
    initialTab = TAB_ROUTES[lastSegment];
  }
  if (request.method === "POST" && pathname !== "/panel/settings/password") {
    await secLog(env2, request, "settings_change", pathname.includes("nodeshare") || pathname.includes("warp") ? "warn" : "info", pathname.replace("/panel/settings/", ""));
  }
  if (request.method === "POST") {
    if (pathname === "/panel/settings/password") {
      initialTab = "settings";
      try {
        const formData = await request.formData();
        const currentPass = String(formData.get("currentPassword") || "");
        const newPass = String(formData.get("newPassword") || "");
        const confirmPass = String(formData.get("confirmPassword") || "");
        const isCurrentValid = await verifyPassword(currentPass, env2);
        if (!isCurrentValid) {
          await secLog(env2, request, "pw_change_fail", "critical", "Wrong current password while changing password");
          flashMessage = { type: "error", text: "Current password was incorrect." };
        } else if (newPass !== confirmPass) {
          flashMessage = { type: "error", text: "New passwords do not match." };
        } else if (newPass.length < 8) {
          flashMessage = { type: "error", text: "New password must be at least 8 characters." };
        } else {
          await setPassword(newPass, env2);
          invalidatePasswordCache();
          await secLog(env2, request, "pw_change", "warn", "Administrator password changed");
          flashMessage = { type: "success", text: "Password updated successfully in KV storage!" };
        }
      } catch (err) {
        const isQuota = err?.message?.toLowerCase().includes("quota") || err?.message?.toLowerCase().includes("limit exceeded");
        flashMessage = {
          type: "error",
          text: isQuota ? "KV write quota exceeded \u2014 try again after daily reset" : err.message || "Failed to update password."
        };
      }
    } else if (pathname === "/panel/settings/nodeshare/regen") {
      initialTab = "settings";
      try {
        const kv = getKV(env2);
        if (!kv) {
          throw new Error("KV binding (MKV) is not available");
        }
        const newToken = generateRandomToken2(24);
        await kv.put(KV_KEYS.nodeShareToken, newToken);
        await settingsChanged(kv, [{ key: KV_KEYS.nodeShareToken, value: newToken }]);
        settings = await getOrInitSettings(env2);
        flashMessage = { type: "success", text: "New Node Share token generated!" };
      } catch (err) {
        const isQuota = err?.message?.toLowerCase().includes("quota") || err?.message?.toLowerCase().includes("limit exceeded");
        flashMessage = {
          type: "error",
          text: isQuota ? "KV write quota exceeded \u2014 try again after daily reset" : err.message || "Failed to regenerate share token."
        };
      }
    } else if (pathname === "/panel/settings/warp/generate") {
      initialTab = "warp";
      try {
        const res = await registerWarpAccount(env2);
        if (res.ok) {
          settings = await getOrInitSettings(env2);
          flashMessage = {
            type: "success",
            text: `Warp account registered successfully! WireGuard & AmneziaWG active with Reserved bytes [${res.reserved}]. <svg class="ic"><use href="#ic-bolt"/></svg>`
          };
        } else {
          flashMessage = {
            type: "error",
            text: res.error || "Failed to register Warp account."
          };
        }
      } catch (err) {
        flashMessage = {
          type: "error",
          text: err.message || "Failed to generate Warp account."
        };
      }
    } else if (pathname === "/panel/settings/protocols") {
      try {
        const kv = getKV(env2);
        if (!kv) {
          throw new Error("KV binding (MKV) is not available");
        }
        const formData = await request.formData();
        const currentSettings = await getOrInitSettings(env2);
        const updates = [];
        let chainSubmitted = false;
        if (formData.has("clientDnsSettings")) {
          initialTab = "dns";
          const value = JSON.stringify(dnsFromForm(formData));
          if (value !== JSON.stringify(currentSettings.clientDns)) updates.push({ key: KV_KEYS.clientDnsSettings, value });
        }
        const check = /* @__PURE__ */ __name((key, fieldName, newVal, oldVal) => {
          if (formData.has(fieldName) && newVal !== oldVal) {
            updates.push({ key, value: newVal });
          }
        }, "check");
        const checkBool = /* @__PURE__ */ __name((key, newVal, oldVal) => {
          if (newVal !== oldVal) {
            updates.push({ key, value: newVal });
          }
        }, "checkBool");
        if (formData.has("vlessUuid")) {
          initialTab = "protocols";
          const newUuid = String(formData.get("vlessUuid") || "").trim();
          if (newUuid && newUuid !== currentSettings.vlessUuid) {
            updates.push({ key: KV_KEYS.vlessUuid, value: newUuid });
          }
        }
        if (formData.has("trojanPassword")) {
          initialTab = "protocols";
          const newTrojan = String(formData.get("trojanPassword") || "").trim();
          if (newTrojan && newTrojan !== currentSettings.trojanPassword) {
            updates.push({ key: KV_KEYS.trojanPassword, value: newTrojan });
          }
        }
        if (formData.has("proxyPath")) {
          initialTab = "protocols";
          const newPath = String(formData.get("proxyPath") || "").trim();
          if (newPath) {
            const formattedPath = newPath.startsWith("/") ? newPath : `/${newPath}`;
            if (formattedPath !== currentSettings.proxyPath) {
              updates.push({ key: KV_KEYS.proxyPath, value: formattedPath });
            }
          }
        }
        if (formData.has("subToken")) {
          initialTab = "protocols";
          const newSubToken = String(formData.get("subToken") || "").trim();
          if (newSubToken && newSubToken !== currentSettings.subToken) {
            updates.push({ key: KV_KEYS.subToken, value: newSubToken });
          }
        }
        if (formData.has("proxyIp")) {
          initialTab = "protocols";
          check(KV_KEYS.proxyIp, "proxyIp", String(formData.get("proxyIp") || "").trim(), currentSettings.proxyIp);
        }
        if (formData.has("relayIp")) {
          initialTab = "protocols";
          check(KV_KEYS.relayIp, "relayIp", String(formData.get("relayIp") || "").trim(), currentSettings.relayIp);
        }
        if (formData.has("nat64Prefixes")) {
          const nat64 = String(formData.get("nat64Prefixes") || "").trim();
          if (nat64.split(/[\s,]+/).filter(Boolean).some((p) => !/^\[?[0-9a-fA-F:]+::\]?(\/96)?$/.test(p))) throw new Error("NAT64 prefixes must look like 2602:fc59:b0:64:: (a /96 ending in ::).");
          check(KV_KEYS.nat64Prefixes, "nat64Prefixes", nat64, currentSettings.nat64Prefixes.join(", "));
        }
        if (formData.has("dnsDoH")) {
          if (!formData.has("vlessUuid")) initialTab = "dns";
          check(KV_KEYS.dnsDoH, "dnsDoH", validateDoh(String(formData.get("dnsDoH") || "").trim()), currentSettings.dnsDoH);
        }
        if (formData.has("allowLANConnection") || formData.has("staticIpList")) {
          initialTab = "protocols";
          const allowLANVal = formData.get("allowLANConnection");
          const allowLANConnection = allowLANVal === "on" || allowLANVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.allowLANConnection, allowLANConnection, String(currentSettings.allowLANConnection));
        }
        if (formData.has("domainFrontingEnabled") || formData.has("frontingSni")) {
          initialTab = "protocols";
          const frontingVal = formData.get("domainFrontingEnabled");
          const domainFrontingEnabled = frontingVal === "on" || frontingVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.domainFrontingEnabled, domainFrontingEnabled, String(currentSettings.domainFrontingEnabled));
          check(KV_KEYS.frontingSni, "frontingSni", String(formData.get("frontingSni") || "cdnjs.cloudflare.com").trim(), currentSettings.frontingSni);
          check(KV_KEYS.frontingHost, "frontingHost", String(formData.get("frontingHost") || "").trim(), currentSettings.frontingHost);
          check(KV_KEYS.frontingCleanIps, "frontingCleanIps", String(formData.get("frontingCleanIps") || "").trim(), currentSettings.frontingCleanIps);
        }
        if (formData.has("staticIpList")) {
          initialTab = "protocols";
          check(KV_KEYS.staticIpList, "staticIpList", String(formData.get("staticIpList") || "").trim(), currentSettings.staticIpList);
        }
        if (formData.has("ssEnabled") || formData.has("ssPassword") || formData.has("ssMethod")) {
          initialTab = "protocols";
          const ssVal = formData.get("ssEnabled");
          const ssEnabled = ssVal === "on" || ssVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.ssEnabled, ssEnabled, String(currentSettings.ssEnabled));
          check(KV_KEYS.ssPassword, "ssPassword", String(formData.get("ssPassword") || "").trim(), currentSettings.ssPassword);
          check(KV_KEYS.ssMethod, "ssMethod", String(formData.get("ssMethod") || "chacha20-ietf-poly1305").trim(), currentSettings.ssMethod);
        }
        if (formData.has("xhttpEnabled") || formData.has("xhttpPath") || formData.has("httpUpgradeEnabled")) {
          initialTab = "protocols";
          const xhttpVal = formData.get("xhttpEnabled");
          const xhttpEnabled = xhttpVal === "on" || xhttpVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.xhttpEnabled, xhttpEnabled, String(currentSettings.xhttpEnabled));
          check(KV_KEYS.xhttpPath, "xhttpPath", String(formData.get("xhttpPath") || "/pars-xhttp").trim(), currentSettings.xhttpPath);
          check(KV_KEYS.xhttpMode, "xhttpMode", String(formData.get("xhttpMode") || "stream-one").trim(), currentSettings.xhttpMode);
          const httpUpVal = formData.get("httpUpgradeEnabled");
          const httpUpgradeEnabled = httpUpVal === "on" || httpUpVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.httpUpgradeEnabled, httpUpgradeEnabled, String(currentSettings.httpUpgradeEnabled));
        }
        if (formData.has("anytlsFingerprint") || formData.has("anytlsAlpn")) {
          initialTab = "protocols";
          check(KV_KEYS.anytlsFingerprint, "anytlsFingerprint", String(formData.get("anytlsFingerprint") || "chrome").trim(), currentSettings.anytlsFingerprint);
          check(KV_KEYS.anytlsAlpn, "anytlsAlpn", String(formData.get("anytlsAlpn") || "h2,http/1.1").trim(), currentSettings.anytlsAlpn);
        }
        if (formData.has("dnsCustom")) {
          if (!formData.has("vlessUuid")) initialTab = "dns";
          check(KV_KEYS.dnsCustom, "dnsCustom", validateDoh(String(formData.get("dnsCustom") || "").trim()), currentSettings.dnsCustom);
        }
        if (formData.has("openvpnEnabled") || formData.has("openvpnPort") || formData.has("openvpnCipher")) {
          initialTab = "protocols";
          const ovpnVal = formData.get("openvpnEnabled");
          const openvpnEnabled = ovpnVal === "on" || ovpnVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.openvpnEnabled, openvpnEnabled, String(currentSettings.openvpnEnabled));
          check(KV_KEYS.openvpnPort, "openvpnPort", String(formData.get("openvpnPort") || "443").trim(), currentSettings.openvpnPort);
          check(KV_KEYS.openvpnProto, "openvpnProto", String(formData.get("openvpnProto") || "tcp").trim(), currentSettings.openvpnProto);
          check(KV_KEYS.openvpnCipher, "openvpnCipher", String(formData.get("openvpnCipher") || "AES-256-GCM").trim(), currentSettings.openvpnCipher);
        }
        if (formData.has("fragmentEnabled") || formData.has("fragmentPackets")) {
          initialTab = "routing";
          const fragmentVal = formData.get("fragmentEnabled");
          const fragmentEnabled = fragmentVal === "on" || fragmentVal === "true" ? "true" : "false";
          checkBool(KV_KEYS.fragmentEnabled, fragmentEnabled, String(currentSettings.fragmentEnabled));
          check(KV_KEYS.fragmentPackets, "fragmentPackets", String(formData.get("fragmentPackets") || "tlshello").trim(), currentSettings.fragmentPackets);
          check(KV_KEYS.fragmentLength, "fragmentLength", String(formData.get("fragmentLength") || "100-200").trim(), currentSettings.fragmentLength);
          check(KV_KEYS.fragmentInterval, "fragmentInterval", String(formData.get("fragmentInterval") || "10-20").trim(), currentSettings.fragmentInterval);
        }
        if (formData.has("tlsFingerprint")) {
          initialTab = "routing";
          const fp = String(formData.get("tlsFingerprint") || "chrome").trim();
          if (!TLS_FINGERPRINTS.includes(fp)) throw new Error("Unknown TLS fingerprint.");
          let finalMask = String(formData.get("finalMask") || "").trim();
          if (finalMask) {
            let parsed = null;
            try {
              parsed = JSON.parse(finalMask);
            } catch {
            }
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error('finalMask must be a JSON object, e.g. {"tcp":[...]}.');
            finalMask = JSON.stringify(parsed);
          }
          check(KV_KEYS.tlsFingerprint, "tlsFingerprint", fp, currentSettings.tlsFingerprint);
          check(KV_KEYS.echConfigList, "echConfigList", String(formData.get("echConfigList") || "").trim(), currentSettings.echConfigList);
          check(KV_KEYS.finalMask, "finalMask", finalMask, currentSettings.finalMask);
          check(KV_KEYS.cipherSuites, "cipherSuites", String(formData.get("cipherSuites") || "").replace(/\s+/g, ""), currentSettings.cipherSuites);
        }
        if (formData.has("routingPreset")) {
          initialTab = "routing";
          check(KV_KEYS.routingPreset, "routingPreset", String(formData.get("routingPreset") || "off").trim(), currentSettings.routingPreset);
        }
        if (formData.has("warpPrivateKey") || formData.has("warpProEnabled") || formData.has("warpPeerPublicKey")) {
          initialTab = "warp";
          const warpProVal = formData.get("warpProEnabled");
          const warpProEnabled = warpProVal === "on" || warpProVal === "true" ? "true" : "false";
          check(KV_KEYS.warpPrivateKey, "warpPrivateKey", String(formData.get("warpPrivateKey") || "").trim(), currentSettings.warpPrivateKey);
          check(KV_KEYS.warpPeerPublicKey, "warpPeerPublicKey", String(formData.get("warpPeerPublicKey") || "").trim(), currentSettings.warpPeerPublicKey);
          check(KV_KEYS.warpIPv6, "warpIPv6", String(formData.get("warpIPv6") || "").trim(), currentSettings.warpIPv6);
          check(KV_KEYS.warpReserved, "warpReserved", String(formData.get("warpReserved") || "").trim(), currentSettings.warpReserved);
          checkBool(KV_KEYS.warpProEnabled, warpProEnabled, String(currentSettings.warpProEnabled));
          check(KV_KEYS.warpAmneziaVersion, "warpAmneziaVersion", String(formData.get("warpAmneziaVersion") || "2").trim(), currentSettings.warpAmneziaVersion);
          check(KV_KEYS.warpNoiseCount, "warpNoiseCount", String(formData.get("warpNoiseCount") || "5").trim(), currentSettings.warpNoiseCount);
          check(KV_KEYS.warpNoiseMin, "warpNoiseMin", String(formData.get("warpNoiseMin") || "10").trim(), currentSettings.warpNoiseMin);
          check(KV_KEYS.warpNoiseMax, "warpNoiseMax", String(formData.get("warpNoiseMax") || "50").trim(), currentSettings.warpNoiseMax);
          check(KV_KEYS.warpNoiseDelay, "warpNoiseDelay", String(formData.get("warpNoiseDelay") || "20").trim(), currentSettings.warpNoiseDelay);
          check(KV_KEYS.warpAmneziaS1, "warpAmneziaS1", String(formData.get("warpAmneziaS1") || "15").trim(), currentSettings.warpAmneziaS1);
          check(KV_KEYS.warpAmneziaS2, "warpAmneziaS2", String(formData.get("warpAmneziaS2") || "25").trim(), currentSettings.warpAmneziaS2);
          check(KV_KEYS.warpAmneziaH1, "warpAmneziaH1", String(formData.get("warpAmneziaH1") || "1").trim(), currentSettings.warpAmneziaH1);
          check(KV_KEYS.warpAmneziaH2, "warpAmneziaH2", String(formData.get("warpAmneziaH2") || "2").trim(), currentSettings.warpAmneziaH2);
          check(KV_KEYS.warpAmneziaH3, "warpAmneziaH3", String(formData.get("warpAmneziaH3") || "3").trim(), currentSettings.warpAmneziaH3);
          check(KV_KEYS.warpAmneziaH4, "warpAmneziaH4", String(formData.get("warpAmneziaH4") || "4").trim(), currentSettings.warpAmneziaH4);
        }
        if (formData.has("chainEnabled") || formData.has("chainType") || formData.has("chainAddress")) {
          initialTab = "routing";
          const chainVal = formData.get("chainEnabled");
          const chainEnabled = chainVal === "on" || chainVal === "true" ? "true" : "false";
          const chainType = String(formData.get("chainType") || "socks").trim();
          const chainAddress = String(formData.get("chainAddress") || "").trim();
          const chainPort = String(formData.get("chainPort") || "1080").trim();
          const chainAuth = String(formData.get("chainAuth") || "").trim();
          if (chainEnabled === "true") {
            if (!["socks", "http"].includes(chainType)) throw new Error("Chain type must be SOCKS5 or HTTP.");
            if (!/^(\[[0-9a-fA-F:.]+\]|[^\s/:\[\]]+)$/.test(chainAddress)) throw new Error("Chain address must be a hostname or IP with no scheme, path or port.");
            if (!/^\d+$/.test(chainPort) || +chainPort < 1 || +chainPort > 65535) throw new Error("Chain port must be 1-65535.");
            if (chainType === "socks" && chainAuth && !/^[^:]+:.+$/.test(chainAuth)) throw new Error("SOCKS5 auth must be user:password.");
          }
          chainSubmitted = true;
          checkBool(KV_KEYS.chainEnabled, chainEnabled, String(currentSettings.chainEnabled));
          check(KV_KEYS.chainType, "chainType", chainType, currentSettings.chainType);
          check(KV_KEYS.chainAddress, "chainAddress", chainAddress, currentSettings.chainAddress);
          check(KV_KEYS.chainPort, "chainPort", chainPort, String(currentSettings.chainPort));
          check(KV_KEYS.chainAuth, "chainAuth", chainAuth, currentSettings.chainAuth);
          check(KV_KEYS.chainSecurity, "chainSecurity", String(formData.get("chainSecurity") || "none").trim(), currentSettings.chainSecurity);
        }
        if (updates.length === 0) {
          flashMessage = { type: "success", text: "No settings were modified \u2014 0 KV writes consumed." };
        } else {
          const written = [];
          try {
            for (const item of updates) {
              try {
                await kv.put(item.key, item.value);
                written.push(item);
              } catch (putErr) {
                const isQuota = putErr?.message?.toLowerCase().includes("quota") || putErr?.message?.toLowerCase().includes("limit exceeded");
                throw new Error(isQuota ? "KV write quota exceeded \u2014 try again after daily reset" : putErr?.message || "Failed to write to KV");
              }
            }
          } finally {
            await settingsChanged(kv, written);
          }
          settings = await getOrInitSettings(env2);
          flashMessage = { type: "success", text: `Saved ${updates.length} updated setting(s) to KV! <svg class="ic"><use href="#ic-sparkle"/></svg>` };
        }
        const liveSettings = await getOrInitSettings(env2);
        if (chainSubmitted && liveSettings.chainEnabled) {
          const result = await testChain(liveSettings);
          flashMessage = result.ok ? { type: "success", text: `${flashMessage.text} Chain test passed: ${result.message}. Open connections keep their old route; new ones use the chain within about a minute.` } : { type: "error", text: `${flashMessage.text} Chain test FAILED: ${result.message}. Proxy traffic will fail until the upstream works or the chain is disabled.` };
        }
      } catch (err) {
        flashMessage = { type: "error", text: err.message || "Failed to save protocol settings." };
      }
    }
  }
  const html2 = renderDashboardPage({
    host: url.host,
    plain: !ppHostInfo(request, env2).tls,
    isDefaultPassword: false,
    flashMessage,
    settings,
    initialTab
  });
  return new Response(html2, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}
async function authorizeSubscription(request, env2, expectedToken) {
  const url = new URL(request.url);
  const queryToken = url.searchParams.get("token");
  if (queryToken && constantTimeEquals(queryToken, expectedToken)) {
    return true;
  }
  const cookies = parseCookies(request);
  const sessionToken = cookies[APP_CONFIG.cookieName];
  if (sessionToken) {
    const session = await verifySessionToken(sessionToken, env2);
    if (session)
      return true;
  }
  return false;
}
var BYPASS_PRESETS = {
  "bypass-iran": ["ir"],
  "bypass-russia": ["ru"],
  "bypass-iran-russia": ["ir", "ru"],
  "bypass-cn": ["cn"]
};
var BYPASS_COUNTRIES = {
  ir: { geosite: "category-ir", suffixes: ["ir"] },
  ru: { geosite: "category-ru", suffixes: ["ru", "su", "xn--p1ai"] },
  cn: { geosite: "cn", suffixes: ["cn"] }
};
var GEO_MIRROR = "https://testingcf.jsdelivr.net/gh";
function bypassCountries(preset) {
  return (BYPASS_PRESETS[preset] || []).map((code) => ({ code, ...BYPASS_COUNTRIES[code] }));
}
function buildClashChainProxy(settings) {
  if (!settings.chainEnabled || !settings.chainAddress)
    return "";
  const type = settings.chainType;
  const isTls = settings.chainSecurity === "tls";
  if (type === "socks" || type === "http") {
    let authYaml = "";
    if (settings.chainAuth && settings.chainAuth.includes(":")) {
      const [user, pass] = settings.chainAuth.split(":");
      authYaml = `
    username: "${user}"
    password: "${pass}"`;
    }
    return `
  - name: "Chain-Upstream"
    type: ${type}
    server: "${settings.chainAddress}"
    port: ${settings.chainPort}${isTls ? "\n    tls: true" : ""}${authYaml}`;
  }
  if (type === "trojan") {
    return `
  - name: "Chain-Upstream"
    type: trojan
    server: "${settings.chainAddress}"
    port: ${settings.chainPort}
    password: "${settings.chainAuth || "password"}"
    tls: ${isTls}
    sni: "${settings.chainSni || settings.chainAddress}"
    network: ${settings.chainTransport}
    ${settings.chainTransport === "ws" ? `ws-opts:
      path: "${settings.chainPath || "/"}"
      headers:
        Host: "${settings.chainHost || settings.chainAddress}"` : ""}`;
  }
  if (type === "vless") {
    return `
  - name: "Chain-Upstream"
    type: vless
    server: "${settings.chainAddress}"
    port: ${settings.chainPort}
    uuid: "${settings.chainAuth || "00000000-0000-0000-0000-000000000000"}"
    cipher: auto
    tls: ${isTls}
    servername: "${settings.chainSni || settings.chainAddress}"
    network: ${settings.chainTransport}
    ${settings.chainTransport === "ws" ? `ws-opts:
      path: "${settings.chainPath || "/"}"
      headers:
        Host: "${settings.chainHost || settings.chainAddress}"` : ""}`;
  }
  return `
  - name: "Chain-Upstream"
    type: ss
    server: "${settings.chainAddress}"
    port: ${settings.chainPort}
    cipher: "chacha20-ietf-poly1305"
    password: "${settings.chainAuth || "secret"}"`;
}
function buildSingboxChainOutbound(settings) {
  if (!settings.chainEnabled || !settings.chainAddress)
    return null;
  const type = settings.chainType;
  const isTls = settings.chainSecurity === "tls";
  if (type === "socks" || type === "http") {
    const outbound = {
      type,
      tag: "chain-upstream",
      server: settings.chainAddress,
      server_port: settings.chainPort
    };
    if (settings.chainAuth && settings.chainAuth.includes(":")) {
      const [username, password] = settings.chainAuth.split(":");
      outbound.username = username;
      outbound.password = password;
    }
    return outbound;
  }
  if (type === "trojan") {
    return {
      type: "trojan",
      tag: "chain-upstream",
      server: settings.chainAddress,
      server_port: settings.chainPort,
      password: settings.chainAuth || "password",
      tls: {
        enabled: isTls,
        server_name: settings.chainSni || settings.chainAddress
      },
      transport: {
        type: settings.chainTransport,
        path: settings.chainPath || "/",
        headers: { Host: settings.chainHost || settings.chainAddress }
      }
    };
  }
  if (type === "vless") {
    return {
      type: "vless",
      tag: "chain-upstream",
      server: settings.chainAddress,
      server_port: settings.chainPort,
      uuid: settings.chainAuth || "00000000-0000-0000-0000-000000000000",
      tls: {
        enabled: isTls,
        server_name: settings.chainSni || settings.chainAddress
      },
      transport: {
        type: settings.chainTransport,
        path: settings.chainPath || "/",
        headers: { Host: settings.chainHost || settings.chainAddress }
      }
    };
  }
  return {
    type: "shadowsocks",
    tag: "chain-upstream",
    server: settings.chainAddress,
    server_port: settings.chainPort,
    method: "chacha20-ietf-poly1305",
    password: settings.chainAuth || "secret"
  };
}
function generateOpenVpnProfile(profile3) {
  if (typeof profile3 !== "string" || !/^remote\s+\S+\s+\d+/m.test(profile3) || !profile3.includes("-----BEGIN CERTIFICATE-----") || !profile3.includes("<key>")) return null;
  return profile3;
}
async function handleXhttpProxy(request, env2, ctx) {
  const settings = await getOrInitSettings(env2);
  const PP = globalThis.PPX; const xPath = new URL(request.url).pathname; let xAcct = null;
  const reader = request.body ? request.body.getReader() : null;
  if (!reader) {
    return new Response("Missing XHTTP Request Body", { status: 400 });
  }
  const { value: firstChunk, done } = await reader.read();
  if (done || !firstChunk || firstChunk.length === 0) {
    return new Response("Empty XHTTP Stream", { status: 400 });
  }
  let targetHost = "";
  let targetPort = 0;
  let initialPayload = new Uint8Array(0);
  let responseHeader = null;
  if (isTrojanPacket(firstChunk)) {
    const trojan = parseTrojanHeader(firstChunk, settings.trojanPassword, PP ? (h) => PP.auth("trojan", h, xPath) : null);
    if (!trojan || !trojan.isValidUser || trojan.command !== 1) {
      return new Response("Trojan Auth Failed", { status: 403 });
    }
    if (trojan.ppxClient) xAcct = PP.open(trojan.ppxClient);
    targetHost = trojan.targetAddress;
    targetPort = trojan.targetPort;
    initialPayload = trojan.payload;
  } else {
    const vless = parseVlessHeader(firstChunk, settings.vlessUuid, PP ? (u) => PP.auth("vless", u, xPath) : null);
    if (!vless || !vless.isValidUser || vless.command !== 1) {
      return new Response("VLESS Auth Failed", { status: 403 });
    }
    if (vless.ppxClient) xAcct = PP.open(vless.ppxClient);
    targetHost = vless.targetAddress;
    targetPort = vless.targetPort;
    initialPayload = vless.payload;
    responseHeader = createVlessResponseHeader(vless.version);
  }
  try {
    const socket = await establishOutboundSocket(targetHost, targetPort, settings).catch((err) => {
      if (!canFallback(settings)) throw err;
      return establishOutboundSocket(targetHost, targetPort, settings, true);
    });
    const writer = socket.writable.getWriter();
    if (xAcct && initialPayload.length) xAcct.up(initialPayload.length);
    if (initialPayload.length > 0) {
      await writer.write(initialPayload);
    }
    const forwardBodyPromise = (async () => {
      try {
        while (true) {
          const { value, done: isDone } = await reader.read();
          if (isDone) break;
          if (value && value.length > 0) {
            if (xAcct) { xAcct.up(value.length); if (!xAcct.ok()) break; }
            await writer.write(value);
          }
        }
        await writer.close();
      } catch (_) {
        socket.close();
      } finally {
        writer.releaseLock();
        reader.releaseLock();
      }
    })();
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(forwardBodyPromise);
    }
    const responseStream = new TransformStream({
      start(controller) {
        if (responseHeader) controller.enqueue(responseHeader);
      },
      transform(chunk, controller) {
        if (xAcct) { xAcct.down(chunk.length); if (!xAcct.ok()) { controller.terminate(); return; } }
        controller.enqueue(chunk);
      },
      flush() { if (xAcct) xAcct.close(); }
    });
    const relay = socket.readable.pipeTo(responseStream.writable).catch(() => socket.close());
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(relay);
    return new Response(responseStream.readable, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Accel-Buffering": "no",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Connection": "keep-alive"
      }
    });
  } catch (err) {
    return new Response("XHTTP Upstream Connection Failed: " + err.message, { status: 502 });
  }
}
function ppHostInfo(request, env2) {
  const h = request.headers;
  const reqUrl = new URL(request.url);
  const hostHeader = h.get("x-forwarded-host") || h.get("host") || reqUrl.host;
  const proto = (h.get("x-forwarded-proto") || reqUrl.protocol.replace(":", "")).split(",")[0].trim();
  const forced = String(env2.PUBLIC_TLS || "").toLowerCase();
  const tls = ["on", "true", "1"].includes(forced) ? true : ["off", "false", "0"].includes(forced) ? false : Boolean(request.cf) || proto === "https";
  const u = new URL(`${tls ? "https" : "http"}://${hostHeader}`);
  return {
    tls,
    host: hostHeader,
    hostname: String(env2.PUBLIC_HOST || u.hostname),
    port: Number(env2.PUBLIC_PORT) || Number(u.port) || (tls ? 443 : 80)
  };
}
async function handleSubscription(pathname, request, env2) {
  const hostInfo = ppHostInfo(request, env2);
  const PLAIN = !hostInfo.tls;
  const url = new URL(request.url);
  const incomingHost = request.headers.get("x-forwarded-host") || request.headers.get("host") || url.host;
  const workerHost = hostInfo.hostname;
  const settings = await getOrInitSettings(env2);
  const isAuthorized = await authorizeSubscription(request, env2, settings.subToken);
  if (!isAuthorized) {
    await secLog(env2, request, "sub_unauthorized", "warn", pathname);
    return new Response(
      JSON.stringify(
        {
          error: "Unauthorized",
          message: "A valid subscription token (?token=...) or active panel session is required."
        },
        null,
        2
      ),
      {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      }
    );
  }
  const cleanIp = settings.proxyIp && settings.proxyIp.trim() ? parseHostPort(settings.proxyIp, 0) : null;
  const serverAddress = cleanIp ? cleanIp.hostname : workerHost;
  const requestedProtocol = pathname.replace(/^\/sub\//, "").toLowerCase();
  if (requestedProtocol === "page") {
    const base = `${PLAIN ? "http" : "https"}://${hostInfo.host}`;
    const tk = `?token=${encodeURIComponent(settings.subToken)}`;
    return new Response(renderSubscriptionPage({ main: `${base}/sub/xray${tk}`, singbox: `${base}/sub/singbox${tk}`, clash: `${base}/sub/clash${tk}` }, hostInfo.host), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  }
  const protocol = requestedProtocol === "all" ? "singbox" : requestedProtocol;
  const defaultPorts = PLAIN ? String(hostInfo.port) : request.cf || /\.(pages|workers)\.dev$/.test(workerHost) ? "443,2053,2083,2087,2096,8443" : String(hostInfo.port);
  const cfPorts = [...new Set(String(env2.PROXY_PORTS ?? defaultPorts).split(",").map(Number).filter((port) => Number.isInteger(port) && port > 0 && port < 65536))];
  if (!cfPorts.length) return Response.json({ error: "Invalid PROXY_PORTS configuration" }, { status: 503 });
  const proxyPath = settings.proxyPath.startsWith("/") ? settings.proxyPath : `/${settings.proxyPath}`;
  const encodedPath = encodeURIComponent(proxyPath);
  const xhttpPath = (settings.xhttpPath || "/pars-xhttp").startsWith("/") ? settings.xhttpPath : `/${settings.xhttpPath}`;
  const encodedXhttpPath = encodeURIComponent(xhttpPath);
  const fragmentQuery = settings.fragmentEnabled && !settings.finalMask ? `&fragment=${encodeURIComponent(`${settings.fragmentPackets},${settings.fragmentLength},${settings.fragmentInterval}`)}` : "";
  let finalMask = null;
  try {
    finalMask = settings.finalMask ? JSON.parse(settings.finalMask) : null;
  } catch {
  }
  const tlsQuery = [["fp", settings.tlsFingerprint], ["alpn", "http/1.1"], ["ech", settings.echConfigList], ["fm", finalMask && settings.finalMask], ["cs", settings.cipherSuites]].filter(([, v]) => v).map(([k, v]) => `&${k}=${encodeURIComponent(v)}`).join("");
  const xrayStream = (sni, host) => ({
    network: "ws",
    security: PLAIN ? "none" : "tls",
    tlsSettings: {
      serverName: sni,
      allowInsecure: false,
      fingerprint: settings.tlsFingerprint,
      alpn: ["http/1.1"],
      ...settings.echConfigList ? { echConfigList: settings.echConfigList } : {},
      ...settings.cipherSuites ? { cipherSuites: settings.cipherSuites } : {}
    },
    wsSettings: { path: proxyPath, headers: { Host: host } },
    ...finalMask ? { finalmask: finalMask } : {}
  });
  const staticIps = (settings.staticIpList || "").split(/[,\n\s]+/).map((s) => s.trim()).filter((s) => s.length > 0);
  const isFronting = settings.domainFrontingEnabled && Boolean(settings.frontingSni);
  const frontSni = settings.frontingSni || "cdnjs.cloudflare.com";
  const frontHost = settings.frontingHost || workerHost;
  const nodePorts = cleanIp?.port ? [cleanIp.port] : cfPorts;
  const nodes = nodePorts.map((port) => ({ port, address: serverAddress, host: workerHost, sni: workerHost, suffix: String(port) }));
  if (isFronting) nodes.push(...nodePorts.slice(0, 2).map((port) => ({ port, address: serverAddress, host: frontHost, sni: frontSni, suffix: `Fronting-${port}` })));
  nodes.push(...[...new Set(staticIps)].map((entry, index) => {
    const { hostname: address, port } = parseHostPort(entry, 443);
    return { port, address, host: workerHost, sni: workerHost, suffix: `StaticIP-${index + 1}` };
  }));
  const uriAddress = (address) => address.includes(":") && !address.startsWith("[") ? `[${address}]` : address;
  const links = (type) => nodes.map((node) => {
    const auth = type === "vless" ? settings.vlessUuid : encodeURIComponent(settings.trojanPassword);
    return `${type}://${auth}@${uriAddress(node.address)}:${node.port}?${type === "vless" ? "encryption=none&" : ""}${PLAIN ? "security=none" : "security=tls"}&type=ws&path=${encodedPath}&host=${encodeURIComponent(node.host)}${PLAIN ? "" : `&sni=${encodeURIComponent(node.sni)}${tlsQuery}${type === "vless" ? fragmentQuery : ""}`}#${encodeURIComponent(`Pars Proxy-${type === "vless" ? "VLESS" : "Trojan"}-${node.suffix}${PP_TAG}`)}`;
  });
  const ssNodes = settings.ssEnabled && SS_METHODS.includes(settings.ssMethod) ? nodes.filter((node) => node.host === node.sni) : [];
  const ssPath = `${proxyPath}/ss`;
  const ssLinks = ssNodes.map((node) => `ss://${btoa(`${settings.ssMethod}:${settings.ssPassword}`)}@${uriAddress(node.address)}:${node.port}/?plugin=${encodeURIComponent(`v2ray-plugin;${PLAIN ? "" : "tls;"}mux=0;host=${node.host};path=${ssPath}`)}#${encodeURIComponent(`Pars Proxy-SS-${node.suffix}${PP_TAG}`)}`);
  if (protocol === "ss" && ssLinks.length) return new Response(ssLinks.join("\n"), { headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });
  if (protocol === "openvpn") {
    const ovpnContent = generateOpenVpnProfile(env2.OPENVPN_CLIENT_PROFILE);
    if (!ovpnContent) return Response.json({ error: "OpenVPN is not provisioned", message: "Deploy native/openvpn on a Linux Docker host with TUN and NET_ADMIN, then configure OPENVPN_CLIENT_PROFILE_FILE. This panel does not emulate OpenVPN over WebSocket." }, { status: 503 });
    return new Response(ovpnContent, {
      status: 200,
      headers: {
        "Content-Type": "application/x-openvpn-profile; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Disposition": `attachment; filename="parsproxy-${workerHost}.ovpn"`
      }
    });
  }
  if (["native", "shadowtls", "shadowsocks", "hysteria2", "tuic", "anytls", "ss"].includes(protocol)) {
    let native;
    try {
      native = JSON.parse(env2.NATIVE_CLIENT_CONFIG || "null");
    } catch {
    }
    if (!native || !Array.isArray(native.outbounds)) return Response.json({ error: "Native protocols are not provisioned", message: "Generate and deploy the native Docker stack, then configure NATIVE_CLIENT_CONFIG_FILE." }, { status: 503 });
    const selected = protocol === "ss" ? "shadowsocks" : protocol;
    if (selected !== "native" && !native.outbounds.some((o) => o.tag === selected)) return Response.json({ error: "Protocol is not configured" }, { status: 503 });
    if (protocol === "ss") {
      const outbound = native.outbounds.find((o) => o.tag === "shadowsocks");
      return new Response(`ss://${btoa(outbound.method + ":" + outbound.password)}@${outbound.server}:${outbound.server_port}#Pars Proxy-Shadowsocks${PP_TAG}`, { headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });
    }
    if (selected !== "native") native.route = { ...native.route, final: selected };
    return Response.json(native, { headers: { "Cache-Control": "no-store" } });
  }
  if (["vless", "trojan", "xray"].includes(protocol) && !(protocol === "xray" && url.searchParams.get("format") === "json")) {
    const content = protocol === "xray" ? btoa([...links("vless"), ...links("trojan"), ...ssLinks].join("\n")) : links(protocol).join("\n");
    return new Response(content, { headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "Profile-Update-Interval": "24",
      "Subscription-Userinfo": "upload=0; download=0; total=107374182400; expire=0"
    } });
  }
  function parseReserved(reserved) {
    if (!reserved)
      return void 0;
    const nums = reserved.replace(/[\[\]]/g, "").split(",").map((s) => parseInt(s.trim(), 10)).filter((n) => !isNaN(n));
    return nums.length > 0 ? nums : void 0;
  }
  __name(parseReserved, "parseReserved");
  __name2(parseReserved, "parseReserved");
  function validateAwgParams(settings2) {
    if (!settings2.warpProEnabled)
      return null;
    const version2 = parseInt(settings2.warpAmneziaVersion || "2", 10);
    const jc = parseInt(settings2.warpNoiseCount || "5", 10);
    const jmin = parseInt(settings2.warpNoiseMin || "10", 10);
    const jmax = parseInt(settings2.warpNoiseMax || "50", 10);
    const s1 = parseInt(settings2.warpAmneziaS1 || "15", 10);
    const s2 = parseInt(settings2.warpAmneziaS2 || "25", 10);
    const h1 = parseInt(settings2.warpAmneziaH1 || "1", 10);
    const h2 = parseInt(settings2.warpAmneziaH2 || "2", 10);
    const h3 = parseInt(settings2.warpAmneziaH3 || "3", 10);
    const h4 = parseInt(settings2.warpAmneziaH4 || "4", 10);
    if ([version2, jc, jmin, jmax, s1, s2, h1, h2, h3, h4].some((v) => isNaN(v) || v < 0)) {
      return null;
    }
    if (jmin > jmax)
      return null;
    return { version: version2, jc, jmin, jmax, s1, s2, h1, h2, h3, h4 };
  }
  __name(validateAwgParams, "validateAwgParams");
  __name2(validateAwgParams, "validateAwgParams");
  if (protocol === "warp") {
    if (!settings.warpPrivateKey) {
      return new Response(
        JSON.stringify(
          {
            error: "Warp Not Configured",
            message: "Warp (WireGuard) credentials are not yet configured in Panel Settings.",
            instructions: "Click ' Generate Warp Account' in Pars Proxy Panel or provide your WireGuard Private Key in Settings."
          },
          null,
          2
        ),
        {
          status: 400,
          headers: { "Content-Type": "application/json; charset=utf-8" }
        }
      );
    }
    const ipv6Address = settings.warpIPv6 ? `, ${settings.warpIPv6}` : "";
    const warpConf = `
[Interface]
PrivateKey = ${settings.warpPrivateKey}
Address = 172.16.0.2/32${ipv6Address}
DNS = 1.1.1.1, 2606:4700:4700::1111

[Peer]
PublicKey = ${settings.warpPeerPublicKey || "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.1:2408
PersistentKeepalive = 25
`.trim();
    return new Response(warpConf, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": `attachment; filename="parsproxy-warp.conf"`
      }
    });
  }
  if (protocol === "amnezia") {
    if (!settings.warpPrivateKey) {
      return new Response(
        JSON.stringify(
          {
            error: "Warp Not Configured",
            message: "AmneziaWG credentials are not yet configured in Panel Settings.",
            instructions: "Click ' Generate Warp Account' in Pars Proxy Panel to automatically create WireGuard & Amnezia credentials."
          },
          null,
          2
        ),
        {
          status: 400,
          headers: { "Content-Type": "application/json; charset=utf-8" }
        }
      );
    }
    const reservedLine = settings.warpReserved ? `Reserved = ${settings.warpReserved}
` : "";
    const ipv6Address = settings.warpIPv6 ? `, ${settings.warpIPv6}` : "";
    const amneziaConf = `
[Interface]
PrivateKey = ${settings.warpPrivateKey}
Address = 172.16.0.2/32${ipv6Address}
DNS = 1.1.1.1, 2606:4700:4700::1111
Jc = ${settings.warpNoiseCount || "5"}
Jmin = ${settings.warpNoiseMin || "10"}
Jmax = ${settings.warpNoiseMax || "50"}
S1 = ${settings.warpAmneziaS1 || "15"}
S2 = ${settings.warpAmneziaS2 || "25"}
H1 = ${settings.warpAmneziaH1 || "1"}
H2 = ${settings.warpAmneziaH2 || "2"}
H3 = ${settings.warpAmneziaH3 || "3"}
H4 = ${settings.warpAmneziaH4 || "4"}

[Peer]
PublicKey = ${settings.warpPeerPublicKey || "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.1:2408
PersistentKeepalive = 25
${reservedLine}`.trim();
    return new Response(amneziaConf, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": `attachment; filename="parsproxy-amnezia.conf"`
      }
    });
  }
  if (protocol === "clash") {
    const hasWarp = Boolean(settings.warpPrivateKey);
    const hasChain = Boolean(settings.chainEnabled && settings.chainAddress);
    const awg = validateAwgParams(settings);
    const chainProxyEntry = "";
    const dialerProxyProp = "";
    const reservedArr = parseReserved(settings.warpReserved);
    const reservedYaml = reservedArr ? `
    reserved: [${reservedArr.join(", ")}]` : "";
    let awgYaml = "";
    if (awg) {
      awgYaml = `
    amnezia-wg-option:
      version: ${awg.version}
      jc: ${awg.jc}
      jmin: ${awg.jmin}
      jmax: ${awg.jmax}
      s1: ${awg.s1}
      s2: ${awg.s2}
      h1: ${awg.h1}
      h2: ${awg.h2}
      h3: ${awg.h3}
      h4: ${awg.h4}`;
    }
    const warpProxyEntry = hasWarp ? `
  - name: "Pars Proxy-Warp${PP_TAG}"
    type: wireguard
    server: 162.159.192.1
    port: 2408
    ip: 172.16.0.2
    public-key: "${settings.warpPeerPublicKey}"
    private-key: "${settings.warpPrivateKey}"
    udp: true
    remote-dns-resolve: true${reservedYaml}${awgYaml}` : "";
    const warpProxyName = hasWarp ? '\n      - "Pars Proxy-Warp${PP_TAG}"' : "";
    const chainProxyName = "";
    let clashRules = "";
    const clashCountries = bypassCountries(settings.routingPreset);
    if (clashCountries.length) {
      clashRules = clashCountries.map(({ code, geosite, suffixes }) => suffixes.map((x) => `
  - DOMAIN-SUFFIX,${x},DIRECT`).join("") + `
  - GEOSITE,${geosite},DIRECT
  - GEOIP,${code.toUpperCase()},DIRECT`).join("") + `
  - GEOIP,lan,DIRECT,no-resolve
  - MATCH,PROXY`;
    } else if (settings.routingPreset === "block-ads") {
      clashRules = `
  - GEOSITE,category-ads-all,REJECT
  - MATCH,PROXY`;
    } else {
      clashRules = `
  - MATCH,PROXY`;
    }
    const vlessClashProxies = nodes.map(({ port, address, host, sni, suffix }) => `
  - name: "Pars Proxy-VLESS-${suffix}${PP_TAG}"
    type: vless
    server: "${address}"
    port: ${port}
    uuid: "${settings.vlessUuid}"
    cipher: auto
    tls: ${PLAIN ? "false" : "true"}
    servername: "${sni}"
    network: ws
    ws-opts:
      path: "${proxyPath}"
      headers:
        Host: "${host}"${dialerProxyProp}`).join("");
    const trojanClashProxies = nodes.map(({ port, address, host, sni, suffix }) => `
  - name: "Pars Proxy-Trojan-${suffix}${PP_TAG}"
    type: trojan
    server: "${address}"
    port: ${port}
    password: "${settings.trojanPassword}"
    tls: ${PLAIN ? "false" : "true"}
    sni: "${sni}"
    network: ws
    ws-opts:
      path: "${proxyPath}"
      headers:
        Host: "${host}"${dialerProxyProp}`).join("");
    const ssClashProxies = ssNodes.map((node) => `
  - name: "Pars Proxy-SS-${node.suffix}${PP_TAG}"
    type: ss
    server: "${node.address}"
    port: ${node.port}
    cipher: "${settings.ssMethod}"
    password: "${settings.ssPassword}"
    udp: false
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      mux: false
      tls: ${PLAIN ? "false" : "true"}
      host: "${node.host}"
      path: "${ssPath}"${dialerProxyProp}`).join("");
    const clashNodeNames = [
      ...nodes.map(({ suffix }) => `"Pars Proxy-VLESS-${suffix}${PP_TAG}"`),
      ...nodes.map(({ suffix }) => `"Pars Proxy-Trojan-${suffix}${PP_TAG}"`),
      ...ssNodes.map((node) => `"Pars Proxy-SS-${node.suffix}${PP_TAG}"`)
    ];
    const clashNodeListStr = clashNodeNames.map((n) => `
      - ${n}`).join("");
    const allowLanStr = settings.allowLANConnection ? "true" : "false";
    const bindAddressStr = settings.allowLANConnection ? "*" : "127.0.0.1";
    const proxiesYaml = `
port: 7890
socks-port: 7891
allow-lan: ${allowLanStr}
bind-address: "${bindAddressStr}"
mode: rule
log-level: info
ipv6: ${settings.clientDns.ipv6}
geo-auto-update: true
geo-update-interval: 72
geox-url:
  geoip: "${GEO_MIRROR}/MetaCubeX/meta-rules-dat@release/geoip.dat"
  geosite: "${GEO_MIRROR}/MetaCubeX/meta-rules-dat@release/geosite.dat"
  mmdb: "${GEO_MIRROR}/MetaCubeX/meta-rules-dat@release/country.mmdb"
  asn: "${GEO_MIRROR}/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"
${clashDns(settings.clientDns, PLAIN ? "1.1.1.1" : workerHost)}

proxies:${vlessClashProxies}${trojanClashProxies}${ssClashProxies}${warpProxyEntry}${chainProxyEntry}

proxy-groups:
  - name: PROXY
    type: select
    proxies:${clashNodeListStr}${warpProxyName}${chainProxyName}
      - "AUTO-FALLBACK"
      - DIRECT

  - name: AUTO-FALLBACK
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:${clashNodeListStr}${warpProxyName}

rules:${clashDnsRules(settings.clientDns)}${clashRules}
`.trim();
    return new Response(proxiesYaml, {
      status: 200,
      headers: {
        "Content-Type": "text/yaml; charset=utf-8",
        "Profile-Update-Interval": "24"
      }
    });
  }
  if (protocol === "singbox") {
    const hasWarp = Boolean(settings.warpPrivateKey);
    const hasChain = Boolean(settings.chainEnabled && settings.chainAddress);
    const detourVal = void 0;
    const vlessSingboxOutbounds = nodes.map(({ port, address, host, sni, suffix }) => ({
      type: "vless",
      tag: `Pars Proxy-VLESS-${suffix}${PP_TAG}`,
      server: address,
      server_port: port,
      uuid: settings.vlessUuid,
      tls: PLAIN ? void 0 : {
        enabled: true,
        server_name: sni,
        alpn: ["http/1.1"],
        utls: { enabled: true, fingerprint: "chrome" }
      },
      transport: {
        type: "ws",
        path: proxyPath,
        headers: {
          Host: host
        }
      },
      ...detourVal ? { detour: detourVal } : {}
    }));
    const trojanSingboxOutbounds = nodes.map(({ port, address, host, sni, suffix }) => ({
      type: "trojan",
      tag: `Pars Proxy-Trojan-${suffix}${PP_TAG}`,
      server: address,
      server_port: port,
      password: settings.trojanPassword,
      tls: PLAIN ? void 0 : {
        enabled: true,
        server_name: sni,
        alpn: ["http/1.1"],
        utls: { enabled: true, fingerprint: "chrome" }
      },
      transport: {
        type: "ws",
        path: proxyPath,
        headers: {
          Host: host
        }
      },
      ...detourVal ? { detour: detourVal } : {}
    }));
    const ssSingboxOutbounds = ssNodes.map((node) => ({
      type: "shadowsocks",
      tag: `Pars Proxy-SS-${node.suffix}${PP_TAG}`,
      server: node.address,
      server_port: node.port,
      method: settings.ssMethod,
      password: settings.ssPassword,
      network: "tcp",
      plugin: "v2ray-plugin",
      plugin_opts: `${PLAIN ? "" : "tls;"}mux=0;host=${node.host};path=${ssPath}`,
      ...detourVal ? { detour: detourVal } : {}
    }));
    const endpoints = [];
    const outboundsList = [
      {
        type: "selector",
        tag: "select",
        outbounds: [
          ...nodes.map(({ suffix }) => `Pars Proxy-VLESS-${suffix}${PP_TAG}`),
          ...nodes.map(({ suffix }) => `Pars Proxy-Trojan-${suffix}${PP_TAG}`),
          ...ssSingboxOutbounds.map((outbound) => outbound.tag),
          ...hasWarp ? ["Pars Proxy-Warp${PP_TAG}"] : [],
          "direct"
        ]
      },
      ...vlessSingboxOutbounds,
      ...trojanSingboxOutbounds,
      ...ssSingboxOutbounds
    ];
    if (hasWarp) {
      const reservedArr = parseReserved(settings.warpReserved);
      endpoints.push({
        type: "wireguard",
        tag: "Pars Proxy-Warp${PP_TAG}",
        system: false,
        address: ["172.16.0.2/32", ...settings.warpIPv6 ? [settings.warpIPv6] : []],
        private_key: settings.warpPrivateKey,
        peers: [{
          address: "162.159.192.1",
          port: 2408,
          public_key: settings.warpPeerPublicKey,
          allowed_ips: ["0.0.0.0/0", "::/0"],
          ...reservedArr ? { reserved: reservedArr } : {}
        }]
      });
    }
    outboundsList.push({ type: "direct", tag: "direct" });
    const routeRules = [{ action: "sniff" }, { protocol: "dns", action: "hijack-dns" }];
    const ruleSets = [];
    const ruleSet = (tag2, repo) => ({ type: "remote", tag: tag2, format: "binary", url: `${GEO_MIRROR}/SagerNet/${repo}@rule-set/${tag2}.srs`, download_detour: "select" });
    const countries = bypassCountries(settings.routingPreset);
    if (countries.length) {
      routeRules.push({ ip_is_private: true, outbound: "direct" });
      for (const { code, geosite, suffixes } of countries) {
        ruleSets.push(ruleSet(`geoip-${code}`, "sing-geoip"), ruleSet(`geosite-${geosite}`, "sing-geosite"));
        routeRules.push({ domain_suffix: suffixes, outbound: "direct" }, { rule_set: [`geosite-${geosite}`, `geoip-${code}`], outbound: "direct" });
      }
    } else if (settings.routingPreset === "block-ads") {
      ruleSets.push(ruleSet("geosite-category-ads-all", "sing-geosite"));
      routeRules.push({ rule_set: ["geosite-category-ads-all"], action: "reject" });
    }
    const listenAddress = settings.allowLANConnection ? "0.0.0.0" : "127.0.0.1";
    const singboxConfig = {
      log: {
        level: "info",
        timestamp: true
      },
      dns: singboxDns(settings.clientDns, PLAIN ? "1.1.1.1" : workerHost),
      inbounds: [
        {
          type: "mixed",
          tag: "mixed-in",
          listen: listenAddress,
          listen_port: 2080
        }
      ],
      outbounds: outboundsList,
      endpoints,
      route: {
        auto_detect_interface: true,
        default_domain_resolver: "bootstrap-dns",
        rule_set: ruleSets,
        final: "select",
        rules: routeRules
      }
    };
    try {
      singboxDnsExtras(singboxConfig, settings.clientDns);
      mergeNativeSubscription(singboxConfig, env2.NATIVE_CLIENT_CONFIG);
    } catch (error3) {
      return Response.json({ error: "Native subscription configuration is invalid", message: error3.message }, { status: 503 });
    }
    return new Response(JSON.stringify(singboxConfig, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Profile-Update-Interval": "24"
      }
    });
  }
  if (protocol === "xray-json" || protocol === "xray" && url.searchParams.get("format") === "json") {
    const listenAddress = settings.allowLANConnection ? "0.0.0.0" : "127.0.0.1";
    const vlessOutbounds = nodes.map(({ port, address, host, sni, suffix }) => ({
      tag: `Pars Proxy-VLESS-${suffix}${PP_TAG}`,
      protocol: "vless",
      settings: {
        vnext: [
          {
            address,
            port,
            users: [
              {
                id: settings.vlessUuid,
                encryption: "none",
                level: 0
              }
            ]
          }
        ]
      },
      streamSettings: xrayStream(sni, host)
    }));
    const trojanOutbounds = nodes.map(({ port, address, host, sni, suffix }) => ({
      tag: `Pars Proxy-Trojan-${suffix}${PP_TAG}`,
      protocol: "trojan",
      settings: {
        servers: [
          {
            address,
            port,
            password: settings.trojanPassword,
            level: 0
          }
        ]
      },
      streamSettings: xrayStream(sni, host)
    }));
    const xrayRules = [];
    const xrayCountries = bypassCountries(settings.routingPreset);
    if (xrayCountries.length) {
      xrayRules.push(
        { type: "field", outboundTag: "direct", ip: ["geoip:private", ...xrayCountries.map(({ code }) => `geoip:${code}`)] },
        { type: "field", outboundTag: "direct", domain: xrayCountries.flatMap(({ geosite, suffixes }) => [`geosite:${geosite}`, ...suffixes.map((x) => `domain:${x}`)]) }
      );
    } else if (settings.routingPreset === "block-ads") {
      xrayRules.push({
        type: "field",
        outboundTag: "block",
        domain: ["geosite:category-ads-all"]
      });
    }
    const xrayClientConfig = {
      log: {
        loglevel: "warning"
      },
      inbounds: [
        {
          tag: "socks-in",
          port: 10808,
          listen: listenAddress,
          protocol: "socks",
          settings: {
            auth: "noauth",
            udp: true
          }
        },
        {
          tag: "http-in",
          port: 10809,
          listen: listenAddress,
          protocol: "http",
          settings: {}
        }
      ],
      outbounds: [
        ...vlessOutbounds,
        ...trojanOutbounds,
        ...ssNodes.map((node) => ({
          tag: `Pars Proxy-SS-${node.suffix}${PP_TAG}`,
          protocol: "shadowsocks",
          settings: { servers: [{ address: node.address, port: node.port, method: settings.ssMethod, password: settings.ssPassword }] },
          streamSettings: { network: "ws", security: PLAIN ? "none" : "tls", tlsSettings: { serverName: node.sni, fingerprint: "chrome" }, wsSettings: { path: ssPath, headers: { Host: node.host } } }
        })),
        {
          protocol: "freedom",
          tag: "direct",
          settings: {}
        },
        {
          protocol: "blackhole",
          tag: "block",
          settings: {
            response: {
              type: "http"
            }
          }
        }
      ],
      routing: {
        domainStrategy: "IPIfNonMatch",
        rules: xrayRules
      }
    };
    const requestedNode = url.searchParams.get("node");
    if (requestedNode) {
      const index = xrayClientConfig.outbounds.findIndex((o) => o.tag === requestedNode && ["vless", "trojan", "shadowsocks"].includes(o.protocol));
      if (index < 0) return Response.json({ error: "Unknown Xray node", message: "Use a proxy outbound tag from this Xray JSON profile." }, { status: 400 });
      xrayClientConfig.outbounds.unshift(...xrayClientConfig.outbounds.splice(index, 1));
    }
    applyXrayDns(xrayClientConfig, settings.clientDns, PLAIN ? "1.1.1.1" : workerHost);
    return new Response(JSON.stringify(xrayClientConfig, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Pars Proxy-Xray-Compatibility": "TUN is managed by your client app; h3 DNS endpoints use HTTPS over TCP",
        "Profile-Update-Interval": "24"
      }
    });
  }
  return new Response("Unknown subscription format", { status: 404 });
}
async function getConnect() {
  if (connectImpl) return connectImpl;
  try {
    ({ connect: connectImpl } = await import("cloudflare:sockets"));
  } catch {
    try {
      ({ connect: connectImpl } = await Promise.resolve().then(() => (init_sockets(), sockets_exports)));
    } catch {
    }
  }
  if (!connectImpl) {
    throw new Error("Raw TCP sockets are not available in this runtime.");
  }
  return connectImpl;
}
function bytesToUuid(bytes, offset = 0) {
  const hex = [];
  for (let i = 0; i < 16; i++) {
    hex.push((bytes[offset + i] < 16 ? "0" : "") + bytes[offset + i].toString(16));
  }
  return [
    hex.slice(0, 4).join(""),
    hex.slice(4, 6).join(""),
    hex.slice(6, 8).join(""),
    hex.slice(8, 10).join(""),
    hex.slice(10, 16).join("")
  ].join("-").toLowerCase();
}
function parseVlessHeader(buffer, expectedUuid, ppxResolve) {
  if (buffer.length < 23) {
    return null;
  }
  const version2 = buffer[0];
  const clientUuid = bytesToUuid(buffer, 1);
  let isValidUser = clientUuid.toLowerCase() === expectedUuid.toLowerCase();
  let ppxClient = null;
  if (!isValidUser && ppxResolve) { ppxClient = ppxResolve(clientUuid.toLowerCase()); isValidUser = !!ppxClient; }
  if (!isValidUser) {
    return null;
  }
  const addonLength = buffer[17];
  let cursor = 18 + addonLength;
  if (cursor + 4 > buffer.length) {
    return null;
  }
  const command = buffer[cursor];
  const targetPort = buffer[cursor + 1] << 8 | buffer[cursor + 2];
  const addressType = buffer[cursor + 3];
  cursor += 4;
  let targetAddress = "";
  if (addressType === 1) {
    if (cursor + 4 > buffer.length)
      return null;
    targetAddress = `${buffer[cursor]}.${buffer[cursor + 1]}.${buffer[cursor + 2]}.${buffer[cursor + 3]}`;
    cursor += 4;
  } else if (addressType === 2) {
    if (cursor + 1 > buffer.length)
      return null;
    const domainLength = buffer[cursor];
    cursor += 1;
    if (cursor + domainLength > buffer.length)
      return null;
    const domainBytes = buffer.subarray(cursor, cursor + domainLength);
    targetAddress = new TextDecoder().decode(domainBytes);
    cursor += domainLength;
  } else if (addressType === 3) {
    if (cursor + 16 > buffer.length)
      return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push((buffer[cursor + i] << 8 | buffer[cursor + i + 1]).toString(16));
    }
    targetAddress = `[${parts.join(":")}]`;
    cursor += 16;
  } else {
    return null;
  }
  const payload = buffer.subarray(cursor);
  return {
    version: version2,
    ppxClient,
    isValidUser,
    command,
    targetAddress,
    targetPort,
    payload
  };
}
function createVlessResponseHeader(version2 = 0) {
  return new Uint8Array([version2, 0]);
}
function sha224Hex(message2) {
  const K = [
    1116352408,
    1899447441,
    3049323471,
    3921009573,
    961987163,
    1508970993,
    2453635748,
    2870763221,
    3624381080,
    310598401,
    607225278,
    1426881987,
    1925078388,
    2162078206,
    2614888103,
    3248222580,
    3835390401,
    4022224774,
    264347078,
    604807628,
    770255983,
    1249150122,
    1555081692,
    1996064986,
    2554220882,
    2821834349,
    2952996808,
    3210313671,
    3336571891,
    3584528711,
    113926993,
    338241895,
    666307205,
    773529912,
    1294757372,
    1396182291,
    1695183700,
    1986661051,
    2177026350,
    2456956037,
    2730485921,
    2820302411,
    3259730800,
    3345764771,
    3516065817,
    3600352804,
    4094571909,
    275423344,
    430227734,
    506948616,
    659060556,
    883997877,
    958139571,
    1322822218,
    1537002063,
    1747873779,
    1955562222,
    2024104815,
    2227730452,
    2361852424,
    2428436474,
    2756734187,
    3204031479,
    3329325298
  ];
  let H0 = 3238371032;
  let H1 = 914150663;
  let H2 = 812702999;
  let H3 = 4144912697;
  let H4 = 4290775857;
  let H5 = 1750603025;
  let H6 = 1694076839;
  let H7 = 3204075428;
  const data = new TextEncoder().encode(message2);
  const bitLen = data.length * 8;
  const padLen = (data.length + 8 >> 6) + 1 << 6;
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 128;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 4, bitLen, false);
  const W = new Int32Array(64);
  for (let i = 0; i < padLen; i += 64) {
    for (let t = 0; t < 16; t++) {
      W[t] = view.getInt32(i + t * 4, false);
    }
    for (let t = 16; t < 64; t++) {
      const s0 = (W[t - 15] >>> 7 | W[t - 15] << 25) ^ (W[t - 15] >>> 18 | W[t - 15] << 14) ^ W[t - 15] >>> 3;
      const s1 = (W[t - 2] >>> 17 | W[t - 2] << 15) ^ (W[t - 2] >>> 19 | W[t - 2] << 13) ^ W[t - 2] >>> 10;
      W[t] = W[t - 16] + s0 + W[t - 7] + s1 | 0;
    }
    let a = H0, b = H1, c = H2, d = H3, e = H4, f = H5, g = H6, h = H7;
    for (let t = 0; t < 64; t++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const temp1 = h + S1 + ch + K[t] + W[t] | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj | 0;
      h = g;
      g = f;
      f = e;
      e = d + temp1 | 0;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2 | 0;
    }
    H0 = H0 + a | 0;
    H1 = H1 + b | 0;
    H2 = H2 + c | 0;
    H3 = H3 + d | 0;
    H4 = H4 + e | 0;
    H5 = H5 + f | 0;
    H6 = H6 + g | 0;
    H7 = H7 + h | 0;
  }
  const words = [H0, H1, H2, H3, H4, H5, H6];
  return words.map((w) => (w >>> 0).toString(16).padStart(8, "0")).join("");
}
function isTrojanPacket(buffer) {
  if (buffer.length < 58)
    return false;
  if (buffer[56] === 13 && buffer[57] === 10) {
    for (let i = 0; i < 56; i++) {
      const b = buffer[i];
      const isHex = b >= 48 && b <= 57 || b >= 97 && b <= 102 || b >= 65 && b <= 70;
      if (!isHex)
        return false;
    }
    return true;
  }
  return false;
}
function parseTrojanHeader(buffer, expectedPassword, ppxResolve) {
  let ppxClient = null;
  if (buffer.length < 60)
    return null;
  let cursor = 0;
  let isValidUser = false;
  const expectedSha224 = sha224Hex(expectedPassword).toLowerCase();
  if (buffer.length >= 58 && buffer[56] === 13 && buffer[57] === 10) {
    const clientHex = new TextDecoder().decode(buffer.subarray(0, 56)).toLowerCase();
    isValidUser = clientHex === expectedSha224;
    if (!isValidUser && ppxResolve) { ppxClient = ppxResolve(clientHex); isValidUser = !!ppxClient; }
    cursor = 58;
  } else {
    const passBytes = new TextEncoder().encode(expectedPassword);
    if (buffer.length > passBytes.length + 2) {
      let match2 = true;
      for (let i = 0; i < passBytes.length; i++) {
        if (buffer[i] !== passBytes[i]) {
          match2 = false;
          break;
        }
      }
      if (match2 && buffer[passBytes.length] === 13 && buffer[passBytes.length + 1] === 10) {
        isValidUser = true;
        cursor = passBytes.length + 2;
      }
    }
  }
  if (!isValidUser) {
    return null;
  }
  if (cursor + 4 > buffer.length) {
    return null;
  }
  const command = buffer[cursor];
  const addressType = buffer[cursor + 1];
  cursor += 2;
  let targetAddress = "";
  if (addressType === 1) {
    if (cursor + 4 > buffer.length)
      return null;
    targetAddress = `${buffer[cursor]}.${buffer[cursor + 1]}.${buffer[cursor + 2]}.${buffer[cursor + 3]}`;
    cursor += 4;
  } else if (addressType === 3) {
    if (cursor + 1 > buffer.length)
      return null;
    const domainLen = buffer[cursor];
    cursor += 1;
    if (cursor + domainLen > buffer.length)
      return null;
    targetAddress = new TextDecoder().decode(buffer.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 4) {
    if (cursor + 16 > buffer.length)
      return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push((buffer[cursor + i] << 8 | buffer[cursor + i + 1]).toString(16));
    }
    targetAddress = `[${parts.join(":")}]`;
    cursor += 16;
  } else {
    return null;
  }
  if (cursor + 4 > buffer.length) {
    return null;
  }
  const targetPort = buffer[cursor] << 8 | buffer[cursor + 1];
  cursor += 2;
  if (buffer[cursor] === 13 && buffer[cursor + 1] === 10) {
    cursor += 2;
  }
  const payload = buffer.subarray(cursor);
  return {
    ppxClient,
    isValidUser,
    command,
    targetAddress,
    targetPort,
    payload
  };
}
async function toUint8Array(data) {
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof Blob !== "undefined" && data instanceof Blob) {
    const buf = await data.arrayBuffer();
    return new Uint8Array(buf);
  }
  if (typeof data === "string") {
    return new TextEncoder().encode(data);
  }
  return null;
}
function decodeBase64Url(str) {
  try {
    let b64 = str.trim();
    if (!b64)
      return null;
    b64 = b64.replace(/-/g, "+").replace(/_/g, "/");
    const remainder = b64.length % 4;
    if (remainder === 2) {
      b64 += "==";
    } else if (remainder === 3) {
      b64 += "=";
    } else if (remainder === 1) {
      return null;
    }
    const binary = atob(b64);
    if (binary.length === 0)
      return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}
function extractEarlyData(headerValue) {
  if (!headerValue)
    return null;
  const raw = headerValue.trim();
  if (!raw)
    return null;
  const candidates = raw.includes(",") ? raw.split(",").map((s) => s.trim()) : [raw];
  for (const candidate of candidates) {
    if (!candidate)
      continue;
    const decoded = decodeBase64Url(candidate);
    if (decoded && decoded.length > 0) {
      return decoded;
    }
  }
  return null;
}
async function handleWebSocketProxy(request, env2, ctx) {
  if (new URL(request.url).pathname.endsWith("/ss")) {
    const settings = await getOrInitSettings(env2);
    if (!settings.ssEnabled || !SS_METHODS.includes(settings.ssMethod)) return new Response("Shadowsocks disabled or unsupported cipher", { status: 503 });
  }
  const upgradeHeader = request.headers.get("Upgrade");
  if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket Upgrade", { status: 426 });
  }
  if (typeof WebSocketPair === "undefined") {
    return new Response(
      JSON.stringify(
        {
          error: "Unsupported Runtime",
          message: "This host cannot carry proxy traffic: it provides no WebSocket upgrade. The panel and subscription links work here, but run the tunnel on Cloudflare Workers/Pages or a Node host (Render, Fly, Railway, Koyeb, Docker)."
        },
        null,
        2
      ),
      { status: 501, headers: { "Content-Type": "application/json; charset=utf-8" } }
    );
  }
  const secProtocol = request.headers.get("sec-websocket-protocol");
  const earlyData = extractEarlyData(secProtocol);
  const webSocketPair = new WebSocketPair();
  const [clientWs, serverWs] = Object.values(webSocketPair);
  serverWs.accept();
  const ppxPath = new URL(request.url).pathname;
  const ssRequest = new URL(request.url).pathname.endsWith("/ss");
  const ssSettings = ssRequest ? await getOrInitSettings(env2) : null;
  const sessionPromise = (ssRequest ? serveShadowsocks(serverWs, ssSettings, Object.assign((host, port, viaRelay) => establishOutboundSocket(host, port, ssSettings, viaRelay), { canRelay: canFallback(ssSettings) }), earlyData) : handleProxySession(serverWs, env2, earlyData, ppxPath)).catch((err) => {
    console.warn("Proxy session error:", err?.message || err);
    try {
      serverWs.close(1011, "Internal Error");
    } catch {
    }
  });
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(sessionPromise);
  }
  const responseHeaders = new Headers();
  if (secProtocol) {
    responseHeaders.set("Sec-WebSocket-Protocol", secProtocol);
  }
  return new Response(null, {
    status: 101,
    webSocket: clientWs,
    headers: responseHeaders
  });
}
function chainReader(socket) {
  const reader = socket.readable.getReader();
  let pending = new Uint8Array(0);
  async function read(size) {
    while (pending.length < size) {
      const { value, done } = await reader.read();
      if (done) throw new Error("Proxy closed during handshake");
      const next = new Uint8Array(pending.length + value.length);
      next.set(pending);
      next.set(value, pending.length);
      pending = next;
    }
    const result = pending.slice(0, size);
    pending = pending.slice(size);
    return result;
  }
  return {
    read,
    release() {
      reader.releaseLock();
      if (pending.length) {
        const prefix = pending;
        const original = socket.readable;
        let source;
        socket.readable = new ReadableStream({
          start(controller) {
            controller.enqueue(prefix);
            source = original.getReader();
          },
          async pull(controller) {
            try {
              const { value, done } = await source.read();
              if (done) {
                source.releaseLock();
                controller.close();
              } else controller.enqueue(value);
            } catch (err) {
              controller.error(err);
            }
          },
          cancel(reason) {
            return source.cancel(reason);
          }
        });
      }
    }
  };
}
async function dialHttpChain(remoteSocket, targetHost, targetPort, chainAuth) {
  const writer = remoteSocket.writable.getWriter();
  const input = chainReader(remoteSocket);
  try {
    const authority2 = `${targetHost.includes(":") ? `[${targetHost}]` : targetHost}:${targetPort}`;
    const auth = chainAuth ? `Proxy-Authorization: Basic ${btoa(String.fromCharCode(...new TextEncoder().encode(chainAuth)))}\r
` : "";
    await writer.write(new TextEncoder().encode(
      `CONNECT ${authority2} HTTP/1.1\r
Host: ${authority2}\r
${auth}\r
`
    ));
    let header = "";
    while (!header.endsWith("\r\n\r\n")) {
      if (header.length >= 16384) throw new Error("HTTP proxy response headers too large");
      header += String.fromCharCode((await input.read(1))[0]);
    }
    if (!/^HTTP\/1\.[01] 2\d\d(?: |\r)/.test(header)) {
      throw new Error(`HTTP proxy CONNECT failed: ${header.split("\r\n")[0]}`);
    }
  } finally {
    writer.releaseLock();
    input.release();
  }
}
function socks5Address(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return [1, ...host.split(".").map(Number)];
  if (host.includes(":")) {
    const split = (s) => s ? s.split(":") : [];
    const [head, tail] = host.includes("::") ? host.split("::").map(split) : [split(host), []];
    const groups = [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail];
    return [4, ...groups.flatMap((g) => {
      const n = parseInt(g, 16);
      return [n >> 8, n & 255];
    })];
  }
  const domain2 = new TextEncoder().encode(host);
  if (!domain2.length || domain2.length > 255) throw new Error("Invalid SOCKS5 target length");
  return [3, domain2.length, ...domain2];
}
async function dialSocks5Chain(remoteSocket, targetHost, targetPort, chainAuth) {
  const writer = remoteSocket.writable.getWriter();
  const input = chainReader(remoteSocket);
  try {
    await writer.write(new Uint8Array(chainAuth ? [5, 1, 2] : [5, 1, 0]));
    const greeting = await input.read(2);
    if (greeting[0] !== 5 || greeting[1] !== (chainAuth ? 2 : 0)) {
      throw new Error("SOCKS5 authentication method rejected");
    }
    if (chainAuth) {
      const split = chainAuth.indexOf(":");
      if (split < 0) throw new Error("SOCKS5 credentials must be user:password");
      const user = new TextEncoder().encode(chainAuth.slice(0, split));
      const pass = new TextEncoder().encode(chainAuth.slice(split + 1));
      if (!user.length || !pass.length || user.length > 255 || pass.length > 255) {
        throw new Error("Invalid SOCKS5 credential length");
      }
      await writer.write(new Uint8Array([1, user.length, ...user, pass.length, ...pass]));
      const auth = await input.read(2);
      if (auth[0] !== 1 || auth[1] !== 0) throw new Error("SOCKS5 credentials rejected");
    }
    await writer.write(new Uint8Array([
      5,
      1,
      0,
      ...socks5Address(targetHost),
      targetPort >> 8 & 255,
      targetPort & 255
    ]));
    const reply = await input.read(4);
    if (reply[0] !== 5 || reply[1] !== 0 || reply[2] !== 0) {
      throw new Error("SOCKS5 connection establishment rejected by upstream proxy");
    }
    const length = reply[3] === 1 ? 4 : reply[3] === 4 ? 16 : reply[3] === 3 ? (await input.read(1))[0] : -1;
    if (length < 0) throw new Error("Invalid SOCKS5 reply address");
    await input.read(length + 2);
  } finally {
    writer.releaseLock();
    input.release();
  }
}
async function establishOutboundSocket(targetHost, targetPort, settings, viaRelay = false) {
  const nativeConnect = await getConnect();
  const connect2 = (address, options) => {
    const hostname = String(address.hostname).replace(/^\[|\]$/g, "");
    const socket2 = nativeConnect({ ...address, hostname: hostname.includes(":") ? `[${hostname}]` : hostname }, options);
    return {
      readable: socket2.readable,
      writable: socket2.writable,
      opened: socket2.opened,
      closed: socket2.closed,
      close: () => socket2.close()
    };
  };
  const cleanHost = targetHost.replace(/^\[|\]$/g, "");
  if (settings.chainEnabled && (!settings.chainAddress || !(settings.chainPort > 0) || !["http", "socks"].includes(settings.chainType))) {
    throw new Error("Configure a valid HTTP or SOCKS5 upstream; unsupported chains cannot fall back to a direct connection");
  }
  if (settings.chainEnabled && settings.chainAddress && settings.chainPort > 0) {
    const socket2 = connect2(
      { hostname: settings.chainAddress.replace(/^\[|\]$/g, ""), port: settings.chainPort },
      settings.chainSecurity === "tls" ? { secureTransport: "on" } : void 0
    );
    try {
      await socket2.opened;
      await (settings.chainType === "http" ? dialHttpChain : dialSocks5Chain)(socket2, cleanHost, targetPort, settings.chainAuth);
    } catch (err) {
      socket2.close();
      throw err;
    }
    return socket2;
  }
  if (viaRelay && settings.relayIp) {
    const socket2 = connect2(parseHostPort(settings.relayIp, targetPort));
    await socket2.opened;
    return socket2;
  }
  if (viaRelay) {
    const addresses = await nat64Addresses(cleanHost, settings.nat64Prefixes);
    const sockets = addresses.map((hostname) => connect2({ hostname, port: targetPort }));
    let timer;
    try {
      const winner = await Promise.race([
        Promise.any(sockets.map((s) => s.opened.then(() => s))),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error("no NAT64 gateway answered within 8s")), 8e3);
        })
      ]);
      for (const s of sockets) if (s !== winner) try {
        s.close();
      } catch {
      }
      return winner;
    } catch (err) {
      for (const s of sockets) try {
        s.close();
      } catch {
      }
      throw err instanceof AggregateError ? new Error("every NAT64 gateway refused the connection") : err;
    } finally {
      clearTimeout(timer);
    }
  }
  const socket = connect2({
    hostname: cleanHost,
    port: targetPort
  });
  await socket.opened;
  return socket;
}
async function testChain(settings, host = "example.com", port = 80) {
  const started = Date.now();
  let socket, timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("timed out after 8s")), 8e3);
  });
  try {
    return await Promise.race([timeout, (async () => {
      socket = await establishOutboundSocket(host, port, settings);
      const writer = socket.writable.getWriter();
      await writer.write(new TextEncoder().encode(`HEAD / HTTP/1.1\r
Host: ${host}\r
Connection: close\r
\r
`));
      writer.releaseLock();
      const reader = socket.readable.getReader();
      const { value } = await reader.read();
      reader.releaseLock();
      const status = new TextDecoder().decode(value || new Uint8Array()).split("\r\n")[0];
      if (!/^HTTP\/1\.[01] \d{3}/.test(status)) throw new Error(`unexpected reply from ${host} via upstream`);
      return { ok: true, message: `${host} answered "${status}" via ${settings.chainType.toUpperCase()} ${settings.chainAddress}:${settings.chainPort} in ${Date.now() - started} ms` };
    })()]);
  } catch (err) {
    return { ok: false, message: err?.message || String(err) };
  } finally {
    clearTimeout(timer);
    try {
      socket?.close();
    } catch {
    }
  }
}
var DEFAULT_NAT64_PREFIXES = "2a01:4f9:c010:3f02:64::, 2a01:4f8:c2c:123f:64::, 2a00:1098:2b::, 2602:fc59:b0:64::, 2602:fc59:11:64::, 2a02:898:146:64::";
function canFallback(settings) {
  return !!settings && !settings.chainEnabled && (!!settings.relayIp || settings.nat64Prefixes.length > 0);
}
async function nat64Addresses(host, prefixes) {
  let ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? host : null;
  if (!ipv4 && !host.includes(":")) {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, { headers: { accept: "application/dns-json" } });
    ipv4 = ((await res.json()).Answer || []).find((a2) => a2.type === 1)?.data || null;
  }
  if (!ipv4) throw new Error(`NAT64 needs an IPv4 target; ${host} has none`);
  const [a, b, c, d] = ipv4.split(".").map(Number);
  const hex = (x, y) => (x << 8 | y).toString(16);
  return prefixes.map((prefix) => `${prefix}${hex(a, b)}:${hex(c, d)}`);
}
function parseHostPort(value, defaultPort) {
  const m = String(value).trim().match(/^\[([^\]]+)\](?::(\d+))?$|^([^:]+)(?::(\d+))?$/);
  if (!m) return { hostname: String(value).trim().replace(/^\[|\]$/g, ""), port: defaultPort };
  return { hostname: m[1] || m[3], port: parseInt(m[2] || m[4], 10) || defaultPort };
}
async function handleProxySession(ws, env2, earlyData, ppxPath) {
  const settings = await getOrInitSettings(env2);
  const PP = globalThis.PPX; let acct = null;
  const resolveV = PP ? (u) => PP.auth("vless", u, ppxPath) : null;
  const resolveT = PP ? (h) => PP.auth("trojan", h, ppxPath) : null;
  let remoteSocket = null;
  let socketWriter = null;
  let hasHandshaked = false;
  let isClosed = false;
  const closeAll = /* @__PURE__ */ __name2((code = 1e3, reason = "Closed") => {
    if (isClosed)
      return;
    isClosed = true;
    if (acct) acct.close();
    if (socketWriter) {
      try {
        socketWriter.close().catch(() => {
        });
      } catch {
      }
      try {
        socketWriter.releaseLock();
      } catch {
      }
      socketWriter = null;
    }
    if (remoteSocket) {
      try {
        remoteSocket.close();
      } catch {
      }
      remoteSocket = null;
    }
    try {
      ws.close(code, reason);
    } catch {
    }
  }, "closeAll");
  async function processPacket(chunk) {
    if (isClosed)
      return;
    if (!hasHandshaked) {
      let targetHost = "";
      let targetPort = 0;
      let initialPayload = new Uint8Array(0);
      let isVless = false;
      let vlessVersion = 0;
      if (isTrojanPacket(chunk)) {
        const trojan = parseTrojanHeader(chunk, settings.trojanPassword, resolveT);
        if (!trojan || !trojan.isValidUser) {
          console.warn("Trojan authentication failed or malformed header");
          closeAll(1008, "Auth Failed");
          return;
        }
        if (trojan.ppxClient) acct = PP.open(trojan.ppxClient);
        if (trojan.command !== 1) {
          console.warn(`Unsupported Trojan command: ${trojan.command} (TCP only)`);
          closeAll(1003, "TCP only");
          return;
        }
        targetHost = trojan.targetAddress;
        targetPort = trojan.targetPort;
        initialPayload = trojan.payload;
      } else {
        const vless = parseVlessHeader(chunk, settings.vlessUuid, resolveV);
        if (!vless || !vless.isValidUser) {
          console.warn("VLESS authentication failed or invalid UUID");
          closeAll(1008, "Auth Failed");
          return;
        }
        if (vless.ppxClient) acct = PP.open(vless.ppxClient);
        if (vless.command !== 1) {
          console.warn(`Unsupported VLESS command: ${vless.command} (TCP only)`);
          closeAll(1003, "TCP only");
          return;
        }
        isVless = true;
        vlessVersion = vless.version;
        targetHost = vless.targetAddress;
        targetPort = vless.targetPort;
        initialPayload = vless.payload;
        const vlessResponse = createVlessResponseHeader(vlessVersion);
        try {
          ws.send(vlessResponse);
        } catch (sendErr) {
          console.warn("Failed to send VLESS response header:", sendErr?.message || sendErr);
          closeAll(1011, "WS Send Error");
          return;
        }
      }
      hasHandshaked = true;
      if (acct && initialPayload.length) acct.up(initialPayload.length);
      const canRelay = canFallback(settings);
      const dial = async (viaRelay) => {
        if (isClosed) return;
        if (remoteSocket) {
          try {
            socketWriter?.releaseLock();
          } catch {
          }
          try {
            remoteSocket.close();
          } catch {
          }
        }
        try {
          remoteSocket = await establishOutboundSocket(targetHost, targetPort, settings, viaRelay);
        } catch (sockErr) {
          if (!viaRelay && canRelay) return dial(true);
          console.warn(`Failed to connect to ${targetHost}:${targetPort}${viaRelay ? " via relay" : ""}:`, sockErr?.message || sockErr);
          closeAll(1001, "Connection Refused");
          return;
        }
        if (isClosed) {
          try {
            remoteSocket.close();
          } catch {
          }
          return;
        }
        const writer = remoteSocket.writable.getWriter();
        socketWriter = writer;
        if (initialPayload.length > 0) {
          try {
            await writer.write(initialPayload);
          } catch (writeErr) {
            if (!viaRelay && canRelay) return dial(true);
            console.warn("Failed to write initial payload:", writeErr?.message || writeErr);
            closeAll(1001, "Socket Write Error");
            return;
          }
        }
        pipeRemoteToWebSocket(remoteSocket.readable, ws, closeAll, !viaRelay && canRelay ? () => dial(true) : null, acct);
      };
      await dial(false);
    } else {
      if (acct) { acct.up(chunk.length); if (!acct.ok()) { closeAll(1008, "Quota/Expired"); return; } }
      if (socketWriter) {
        try {
          await socketWriter.write(chunk);
        } catch (writeErr) {
          console.warn("Failed to write chunk to remote socket:", writeErr?.message || writeErr);
          closeAll(1001, "Socket Write Error");
        }
      }
    }
  }
  __name(processPacket, "processPacket");
  __name2(processPacket, "processPacket");
  let messageQueue = Promise.resolve();
  if (earlyData && earlyData.length > 0) {
    messageQueue = messageQueue.then(() => processPacket(earlyData)).catch((err) => {
      console.warn("Early-data packet processing error:", err?.message || err);
      closeAll(1011, "Early Data Error");
    });
  }
  ws.addEventListener("message", (event) => {
    messageQueue = messageQueue.then(async () => {
      if (isClosed)
        return;
      const chunk = await toUint8Array(event.data);
      if (!chunk || chunk.length === 0)
        return;
      await processPacket(chunk);
    }).catch((err) => {
      console.warn("WebSocket packet processing error:", err?.message || err);
      closeAll(1011, "Stream Error");
    });
  });
  ws.addEventListener("close", () => closeAll(1e3, "Client Disconnected"));
  ws.addEventListener("error", (e) => {
    console.warn("WebSocket client error:", e);
    closeAll(1006, "Abnormal Closure");
  });
  return new Promise((resolve) => {
    const interval = setInterval(() => {
      if (isClosed) {
        clearInterval(interval);
        resolve();
      }
    }, 1e3);
    ws.addEventListener("close", () => {
      clearInterval(interval);
      resolve();
    });
  });
}
async function pipeRemoteToWebSocket(readable, ws, onClose, retryIfEmpty = null, acct = null) {
  const reader = readable.getReader();
  let received = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done)
        break;
      if (value && value.length > 0) {
        received = true;
        if (acct) { acct.down(value.length); if (!acct.ok()) break; }
        try {
          ws.send(value);
        } catch {
          break;
        }
      }
    }
  } catch (err) {
    console.warn("Pipe remote read error:", err?.message || err);
  } finally {
    try {
      reader.releaseLock();
    } catch {
    }
  }
  if (!received && retryIfEmpty) return retryIfEmpty();
  onClose(1e3, "Remote stream finished");
}
async function handleDnsQuery(request, env2) {
  const settings = await getOrInitSettings(env2);
  const upstreamUrl = settings.dnsCustom && settings.dnsCustom.trim().length > 0 ? settings.dnsCustom.trim() : settings.dnsDoH || "https://cloudflare-dns.com/dns-query";
  const url = new URL(request.url);
  try {
    if (request.method === "GET") {
      const dnsParam = url.searchParams.get("dns");
      if (!dnsParam) {
        return new Response("Missing 'dns' query parameter in GET /dns-query", {
          status: 400,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }
      const upstreamResponse = await fetchDnsWithFallback(upstreamUrl, settings.clientDns.gatewayFallbacks, {
        method: "GET",
        headers: {
          Accept: "application/dns-message"
        }
      }, env2.DNS_FETCH || fetch, dnsParam);
      const responseHeaders = new Headers(upstreamResponse.headers);
      responseHeaders.set("Access-Control-Allow-Origin", "*");
      responseHeaders.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      responseHeaders.set("Content-Type", "application/dns-message");
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        headers: responseHeaders
      });
    }
    if (request.method === "POST") {
      const contentType = request.headers.get("content-type") || "";
      if (!contentType.includes("application/dns-message")) {
        return new Response("Expected Content-Type: application/dns-message", {
          status: 415,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }
      const body = await request.arrayBuffer();
      const upstreamResponse = await fetchDnsWithFallback(upstreamUrl, settings.clientDns.gatewayFallbacks, {
        method: "POST",
        headers: {
          "Content-Type": "application/dns-message",
          Accept: "application/dns-message"
        },
        body
      }, env2.DNS_FETCH || fetch);
      const responseHeaders = new Headers(upstreamResponse.headers);
      responseHeaders.set("Access-Control-Allow-Origin", "*");
      responseHeaders.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      responseHeaders.set("Content-Type", "application/dns-message");
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        headers: responseHeaders
      });
    }
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Accept"
        }
      });
    }
    return new Response("Method Not Allowed", { status: 405 });
  } catch (err) {
    console.warn("DoH upstream error:", err.message);
    return new Response(`DoH Upstream Gateway Error: ${err.message}`, {
      status: 502,
      headers: { "Content-Type": "text/plain; charset=utf-8" }
    });
  }
}
async function handleDnsJson(request, env2) {
  const settings = await getOrInitSettings(env2);
  const upstreamUrl = settings.dnsCustom && settings.dnsCustom.trim().length > 0 ? settings.dnsCustom.trim() : settings.dnsDoH || "https://cloudflare-dns.com/dns-query";
  const url = new URL(request.url);
  const name = url.searchParams.get("name");
  const type = url.searchParams.get("type") || "A";
  if (!name) {
    return new Response(JSON.stringify({ error: "Missing 'name' query parameter" }, null, 2), {
      status: 400,
      headers: { "Content-Type": "application/json; charset=utf-8" }
    });
  }
  try {
    const data = await queryDnsJson(upstreamUrl, name, type, (endpoint, init) => fetchDnsWithFallback(endpoint, settings.clientDns.gatewayFallbacks, init, env2.DNS_FETCH || fetch));
    return new Response(JSON.stringify(data, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Access-Control-Allow-Origin": "*"
      }
    });
  } catch (err) {
    console.warn("DoH JSON upstream error:", err.message);
    return new Response(JSON.stringify({ error: "Bad Gateway", details: err.message }, null, 2), {
      status: err instanceof RangeError ? 400 : 502,
      headers: { "Content-Type": "application/json; charset=utf-8" }
    });
  }
}
async function authorizeShareRequest(request, env2, expectedToken) {
  const url = new URL(request.url);
  const queryToken = url.searchParams.get("token");
  const sessionToken = getSessionCookie(request);
  if (sessionToken) {
    const session = await verifySessionToken(sessionToken, env2);
    if (session) {
      return { authorized: true, isAdminSession: true };
    }
  }
  if (queryToken && constantTimeEquals(queryToken, expectedToken)) {
    return { authorized: true, isAdminSession: false };
  }
  return { authorized: false, isAdminSession: false };
}
async function handleNodeExport(request, env2) {
  const url = new URL(request.url);
  const settings = await getOrInitSettings(env2);
  const { authorized, isAdminSession } = await authorizeShareRequest(request, env2, settings.nodeShareToken);
  if (!authorized) {
    return new Response(
      JSON.stringify(
        {
          error: "Unauthorized",
          message: "A valid nodeShareToken is required to access the node export feed."
        },
        null,
        2
      ),
      {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      }
    );
  }
  const includeSecrets = isAdminSession && url.searchParams.get("includeSecrets") === "true";
  const exportPayload = {
    schema: "parsproxy-node-export/v1",
    app: "Pars Proxy Panel",
    version: APP_CONFIG.version,
    exportedAt: (/* @__PURE__ */ new Date()).toISOString(),
    nodeShareToken: settings.nodeShareToken,
    settings: {
      proxyPath: settings.proxyPath,
      proxyIp: settings.proxyIp,
      relayIp: settings.relayIp,
      dnsDoH: settings.dnsDoH,
      dnsCustom: settings.dnsCustom,
      clientDns: settings.clientDns,
      allowLANConnection: settings.allowLANConnection,
      fragmentEnabled: settings.fragmentEnabled,
      fragmentPackets: settings.fragmentPackets,
      fragmentLength: settings.fragmentLength,
      fragmentInterval: settings.fragmentInterval,
      routingPreset: settings.routingPreset,
      tlsFingerprint: settings.tlsFingerprint,
      echConfigList: settings.echConfigList,
      finalMask: settings.finalMask,
      cipherSuites: settings.cipherSuites,
      // Warp Pro & AmneziaWG
      warpProEnabled: settings.warpProEnabled,
      warpPeerPublicKey: settings.warpPeerPublicKey,
      warpAmneziaVersion: settings.warpAmneziaVersion,
      warpNoiseCount: settings.warpNoiseCount,
      warpNoiseMin: settings.warpNoiseMin,
      warpNoiseMax: settings.warpNoiseMax,
      warpNoiseDelay: settings.warpNoiseDelay,
      warpAmneziaS1: settings.warpAmneziaS1,
      warpAmneziaS2: settings.warpAmneziaS2,
      warpAmneziaH1: settings.warpAmneziaH1,
      warpAmneziaH2: settings.warpAmneziaH2,
      warpAmneziaH3: settings.warpAmneziaH3,
      warpAmneziaH4: settings.warpAmneziaH4,
      // Chain Proxy
      chainEnabled: settings.chainEnabled,
      chainType: settings.chainType,
      chainAddress: settings.chainAddress,
      chainPort: settings.chainPort,
      chainPath: settings.chainPath,
      chainSecurity: settings.chainSecurity,
      chainTransport: settings.chainTransport,
      chainSni: settings.chainSni,
      chainHost: settings.chainHost
    }
  };
  if (includeSecrets) {
    exportPayload.secrets = {
      vlessUuid: settings.vlessUuid,
      trojanPassword: settings.trojanPassword,
      subToken: settings.subToken,
      chainAuth: settings.chainAuth,
      warpPrivateKey: settings.warpPrivateKey,
      warpIPv6: settings.warpIPv6,
      warpReserved: settings.warpReserved
    };
  }
  return new Response(JSON.stringify(exportPayload, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store"
    }
  });
}
async function handleNodeImport(request, env2) {
  const sessionToken = getSessionCookie(request);
  if (!sessionToken) {
    return new Response(JSON.stringify({ error: "Unauthorized", message: "Admin session required." }), {
      status: 401,
      headers: { "Content-Type": "application/json; charset=utf-8" }
    });
  }
  const session = await verifySessionToken(sessionToken, env2);
  if (!session) {
    return new Response(JSON.stringify({ error: "Unauthorized", message: "Session expired." }), {
      status: 401,
      headers: { "Content-Type": "application/json; charset=utf-8" }
    });
  }
  try {
    const body = await request.json().catch(() => ({}));
    const importData = body.settings || body;
    if (!importData || typeof importData !== "object") {
      return new Response(JSON.stringify({ error: "Bad Request", message: "Invalid configuration JSON." }), {
        status: 400,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const kv = getKV(env2);
    if (!kv) {
      return new Response(JSON.stringify({ error: "KV Missing", message: "KV binding MKV is required." }), {
        status: 500,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const currentSettings = await getOrInitSettings(env2);
    const importedKeys = [];
    const pendingWrites = [];
    const queueWrite = /* @__PURE__ */ __name2((key, newVal, currentVal, fieldName) => {
      if (newVal !== void 0 && String(newVal).trim() !== String(currentVal).trim()) {
        pendingWrites.push({ key, value: String(newVal).trim(), fieldName });
      }
    }, "queueWrite");
    if (typeof importData.proxyPath === "string") {
      queueWrite(KV_KEYS.proxyPath, importData.proxyPath, currentSettings.proxyPath, "proxyPath");
    }
    if (typeof importData.proxyIp === "string") {
      queueWrite(KV_KEYS.proxyIp, importData.proxyIp, currentSettings.proxyIp, "proxyIp");
    }
    if (typeof importData.relayIp === "string") {
      queueWrite(KV_KEYS.relayIp, importData.relayIp.trim(), currentSettings.relayIp, "relayIp");
    }
    if (typeof importData.dnsDoH === "string") {
      queueWrite(KV_KEYS.dnsDoH, validateDoh(importData.dnsDoH.trim()), currentSettings.dnsDoH, "dnsDoH");
    }
    if (importData.clientDns !== void 0) {
      queueWrite(KV_KEYS.clientDnsSettings, JSON.stringify(normalizeDns(importData.clientDns)), JSON.stringify(currentSettings.clientDns), "clientDns");
    }
    if (typeof importData.dnsCustom === "string") {
      queueWrite(KV_KEYS.dnsCustom, validateDoh(importData.dnsCustom.trim()), currentSettings.dnsCustom, "dnsCustom");
    }
    if (importData.allowLANConnection !== void 0) {
      queueWrite(KV_KEYS.allowLANConnection, String(importData.allowLANConnection), currentSettings.allowLANConnection, "allowLANConnection");
    }
    if (importData.fragmentEnabled !== void 0) {
      queueWrite(KV_KEYS.fragmentEnabled, String(importData.fragmentEnabled), currentSettings.fragmentEnabled, "fragmentEnabled");
    }
    if (typeof importData.fragmentPackets === "string") {
      queueWrite(KV_KEYS.fragmentPackets, importData.fragmentPackets, currentSettings.fragmentPackets, "fragmentPackets");
    }
    if (typeof importData.fragmentLength === "string") {
      queueWrite(KV_KEYS.fragmentLength, importData.fragmentLength, currentSettings.fragmentLength, "fragmentLength");
    }
    if (typeof importData.fragmentInterval === "string") {
      queueWrite(KV_KEYS.fragmentInterval, importData.fragmentInterval, currentSettings.fragmentInterval, "fragmentInterval");
    }
    if (typeof importData.routingPreset === "string") {
      queueWrite(KV_KEYS.routingPreset, importData.routingPreset, currentSettings.routingPreset, "routingPreset");
    }
    if (importData.warpProEnabled !== void 0) {
      queueWrite(KV_KEYS.warpProEnabled, String(importData.warpProEnabled), currentSettings.warpProEnabled, "warpProEnabled");
    }
    if (typeof importData.warpAmneziaVersion === "string") {
      queueWrite(KV_KEYS.warpAmneziaVersion, importData.warpAmneziaVersion, currentSettings.warpAmneziaVersion, "warpAmneziaVersion");
    }
    if (typeof importData.warpNoiseCount === "string") {
      queueWrite(KV_KEYS.warpNoiseCount, importData.warpNoiseCount, currentSettings.warpNoiseCount, "warpNoiseCount");
    }
    if (typeof importData.warpNoiseMin === "string") {
      queueWrite(KV_KEYS.warpNoiseMin, importData.warpNoiseMin, currentSettings.warpNoiseMin, "warpNoiseMin");
    }
    if (typeof importData.warpNoiseMax === "string") {
      queueWrite(KV_KEYS.warpNoiseMax, importData.warpNoiseMax, currentSettings.warpNoiseMax, "warpNoiseMax");
    }
    if (typeof importData.warpNoiseDelay === "string") {
      queueWrite(KV_KEYS.warpNoiseDelay, importData.warpNoiseDelay, currentSettings.warpNoiseDelay, "warpNoiseDelay");
    }
    if (typeof importData.warpAmneziaS1 === "string") {
      queueWrite(KV_KEYS.warpAmneziaS1, importData.warpAmneziaS1, currentSettings.warpAmneziaS1, "warpAmneziaS1");
    }
    if (typeof importData.warpAmneziaS2 === "string") {
      queueWrite(KV_KEYS.warpAmneziaS2, importData.warpAmneziaS2, currentSettings.warpAmneziaS2, "warpAmneziaS2");
    }
    if (typeof importData.warpAmneziaH1 === "string") {
      queueWrite(KV_KEYS.warpAmneziaH1, importData.warpAmneziaH1, currentSettings.warpAmneziaH1, "warpAmneziaH1");
    }
    if (typeof importData.warpAmneziaH2 === "string") {
      queueWrite(KV_KEYS.warpAmneziaH2, importData.warpAmneziaH2, currentSettings.warpAmneziaH2, "warpAmneziaH2");
    }
    if (typeof importData.warpAmneziaH3 === "string") {
      queueWrite(KV_KEYS.warpAmneziaH3, importData.warpAmneziaH3, currentSettings.warpAmneziaH3, "warpAmneziaH3");
    }
    if (typeof importData.warpAmneziaH4 === "string") {
      queueWrite(KV_KEYS.warpAmneziaH4, importData.warpAmneziaH4, currentSettings.warpAmneziaH4, "warpAmneziaH4");
    }
    if (importData.chainEnabled !== void 0) {
      queueWrite(KV_KEYS.chainEnabled, String(importData.chainEnabled), currentSettings.chainEnabled, "chainEnabled");
    }
    if (typeof importData.chainType === "string") {
      queueWrite(KV_KEYS.chainType, importData.chainType, currentSettings.chainType, "chainType");
    }
    if (typeof importData.chainAddress === "string") {
      queueWrite(KV_KEYS.chainAddress, importData.chainAddress, currentSettings.chainAddress, "chainAddress");
    }
    if (importData.chainPort !== void 0) {
      queueWrite(KV_KEYS.chainPort, String(importData.chainPort), currentSettings.chainPort, "chainPort");
    }
    if (typeof importData.chainPath === "string") {
      queueWrite(KV_KEYS.chainPath, importData.chainPath, currentSettings.chainPath, "chainPath");
    }
    if (typeof importData.chainSecurity === "string") {
      queueWrite(KV_KEYS.chainSecurity, importData.chainSecurity, currentSettings.chainSecurity, "chainSecurity");
    }
    if (typeof importData.chainTransport === "string") {
      queueWrite(KV_KEYS.chainTransport, importData.chainTransport, currentSettings.chainTransport, "chainTransport");
    }
    if (typeof importData.chainSni === "string") {
      queueWrite(KV_KEYS.chainSni, importData.chainSni, currentSettings.chainSni, "chainSni");
    }
    for (const field of ["tlsFingerprint", "echConfigList", "finalMask", "cipherSuites"]) {
      if (typeof importData[field] === "string") queueWrite(KV_KEYS[field], importData[field], currentSettings[field], field);
    }
    if (typeof importData.chainHost === "string") {
      queueWrite(KV_KEYS.chainHost, importData.chainHost, currentSettings.chainHost, "chainHost");
    }
    const secrets = body.secrets;
    if (secrets && typeof secrets === "object") {
      if (typeof secrets.vlessUuid === "string" && secrets.vlessUuid && secrets.vlessUuid !== currentSettings.vlessUuid) {
        pendingWrites.push({ key: KV_KEYS.vlessUuid, value: secrets.vlessUuid, fieldName: "vlessUuid" });
      }
      if (typeof secrets.trojanPassword === "string" && secrets.trojanPassword && secrets.trojanPassword !== currentSettings.trojanPassword) {
        pendingWrites.push({ key: KV_KEYS.trojanPassword, value: secrets.trojanPassword, fieldName: "trojanPassword" });
      }
      if (typeof secrets.chainAuth === "string" && secrets.chainAuth && secrets.chainAuth !== currentSettings.chainAuth) {
        pendingWrites.push({ key: KV_KEYS.chainAuth, value: secrets.chainAuth, fieldName: "chainAuth" });
      }
      if (typeof secrets.warpPrivateKey === "string" && secrets.warpPrivateKey && secrets.warpPrivateKey !== currentSettings.warpPrivateKey) {
        pendingWrites.push({ key: KV_KEYS.warpPrivateKey, value: secrets.warpPrivateKey, fieldName: "warpPrivateKey" });
      }
    }
    const written = [];
    try {
      for (const item of pendingWrites) {
        try {
          await kv.put(item.key, item.value);
          importedKeys.push(item.fieldName);
          written.push(item);
        } catch (putErr) {
          const isQuota = putErr?.message?.toLowerCase().includes("quota") || putErr?.message?.toLowerCase().includes("limit exceeded");
          throw new Error(isQuota ? "KV write quota exceeded \u2014 try again after daily reset" : putErr?.message || "Failed to write imported key to KV");
        }
      }
    } finally {
      await settingsChanged(kv, written);
    }
    return new Response(
      JSON.stringify(
        {
          ok: true,
          message: importedKeys.length > 0 ? `Successfully imported ${importedKeys.length} changed setting(s) into Pars Proxy KV.` : "No changes detected in imported payload \u2014 0 KV writes consumed.",
          importedCount: importedKeys.length,
          importedKeys
        },
        null,
        2
      ),
      {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      }
    );
  } catch (err) {
    const isQuota = err?.message?.toLowerCase().includes("quota") || err?.message?.toLowerCase().includes("limit exceeded");
    return new Response(
      JSON.stringify({
        error: isQuota ? "KV Quota Exceeded" : "Import Error",
        message: isQuota ? "KV write quota exceeded \u2014 try again after daily reset" : err.message || "Failed to process import payload."
      }),
      {
        status: isQuota ? 429 : 500,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      }
    );
  }
}
var __defProp2;
var __defNormalProp;
var __name2;
var __publicField;
var _timeOrigin;
var _performanceNow;
var nodeTiming;
var PerformanceEntry;
var PerformanceMark;
var PerformanceMeasure;
var PerformanceResourceTiming;
var PerformanceObserverEntryList;
var Performance;
var PerformanceObserver;
var performance;
var noop_default;
var _console;
var _ignoreErrors;
var _stderr;
var _stdout;
var log;
var info;
var trace;
var debug;
var table;
var error;
var warn;
var createTask;
var clear;
var count;
var countReset;
var dir;
var dirxml;
var group;
var groupEnd;
var groupCollapsed;
var profile;
var profileEnd;
var time;
var timeEnd;
var timeLog;
var timeStamp;
var Console;
var _times;
var _stdoutErrorHandler;
var _stderrErrorHandler;
var workerdConsole;
var assert;
var clear2;
var context;
var count2;
var countReset2;
var createTask2;
var debug2;
var dir2;
var dirxml2;
var error2;
var group2;
var groupCollapsed2;
var groupEnd2;
var info2;
var log2;
var profile2;
var profileEnd2;
var table2;
var time2;
var timeEnd2;
var timeLog2;
var timeStamp2;
var trace2;
var warn2;
var console_default;
var hrtime;
var ReadStream;
var WriteStream;
var Process;
var globalProcess;
var getBuiltinModule;
var exit;
var platform;
var nextTick;
var unenvProcess;
var abort;
var addListener;
var allowedNodeEnvironmentFlags;
var hasUncaughtExceptionCaptureCallback;
var setUncaughtExceptionCaptureCallback;
var loadEnvFile;
var sourceMapsEnabled;
var arch;
var argv;
var argv0;
var chdir;
var config;
var connected;
var constrainedMemory;
var availableMemory;
var cpuUsage;
var cwd;
var debugPort;
var dlopen;
var disconnect;
var emit;
var emitWarning;
var env;
var eventNames;
var execArgv;
var execPath;
var finalization;
var features;
var getActiveResourcesInfo;
var getMaxListeners;
var hrtime3;
var kill;
var listeners;
var listenerCount;
var memoryUsage;
var on;
var off;
var once;
var pid;
var ppid;
var prependListener;
var prependOnceListener;
var rawListeners;
var release;
var removeAllListeners;
var removeListener;
var report;
var resourceUsage;
var setMaxListeners;
var setSourceMapsEnabled;
var stderr;
var stdin;
var stdout;
var title;
var throwDeprecation;
var traceDeprecation;
var umask;
var uptime;
var version;
var versions;
var domain;
var initgroups;
var moduleLoadList;
var reallyExit;
var openStdin;
var assert2;
var binding;
var send;
var exitCode;
var channel;
var getegid;
var geteuid;
var getgid;
var getgroups;
var getuid;
var setegid;
var seteuid;
var setgid;
var setgroups;
var setuid;
var permission;
var mainModule;
var _events;
var _eventsCount;
var _exiting;
var _maxListeners;
var _debugEnd;
var _debugProcess;
var _fatalException;
var _getActiveHandles;
var _getActiveRequests;
var _kill;
var _preload_modules;
var _rawDebug;
var _startProfilerIdleNotifier;
var _stopProfilerIdleNotifier;
var _tickCallback;
var _disconnect;
var _handleQueue;
var _pendingMessage;
var _channel;
var _send;
var _linkedBinding;
var _process;
var process_default;
var APP_CONFIG;
var KV_KEYS;
var cachedSettings;
var cachedSettingsTimestamp;
var CACHE_TTL_MS;
var webcrypto_default;
var isCryptoKey;
var encoder;
var decoder;
var MAX_INT32;
var encodeBase64;
var encode;
var decodeBase64;
var decode;
var JOSEError;
var JWTClaimValidationFailed;
var JWTExpired;
var JOSEAlgNotAllowed;
var JOSENotSupported;
var JWEDecryptionFailed;
var JWEInvalid;
var JWSInvalid;
var JWTInvalid;
var JWKInvalid;
var JWKSInvalid;
var JWKSNoMatchingKey;
var JWKSMultipleMatchingKeys;
var JWKSTimeout;
var JWSSignatureVerificationFailed;
var invalid_key_input_default;
var is_key_like_default;
var types;
var isDisjoint;
var is_disjoint_default;
var check_key_length_default;
var parse;
var jwk_to_key_default;
var exportKeyValue;
var privCache;
var pubCache;
var isKeyObject;
var importAndCache;
var normalizePublicKey;
var normalizePrivateKey;
var normalize_key_default;
var tag;
var jwkMatchesOp;
var symmetricTypeCheck;
var asymmetricTypeCheck;
var check_key_type_default;
var checkKeyTypeWithJwk;
var validate_crit_default;
var validateAlgorithms;
var validate_algorithms_default;
var verify;
var verify_default;
var epoch_default;
var minute;
var hour;
var day;
var week;
var year;
var REGEX;
var secs_default;
var normalizeTyp;
var checkAudiencePresence;
var jwt_claims_set_default;
var sign;
var sign_default;
var FlattenedSign;
var CompactSign;
var ProduceJWT;
var SignJWT;
var cachedJwtSecret;
var cachedPasswordConfigured;
var cachedAdminPassword;
var MASCOT_SVG;
var BASE_STYLES;
var P;
var A24;
var connectImpl;
var THEME_BG_DATA_URIS;
var src_default;
var init_worker = __esm({
  "../worker.js"() {
    init_functionsRoutes_0_6698010974737841();
    __defProp2 = Object.defineProperty;
    __defNormalProp = /* @__PURE__ */ __name((obj, key, value) => key in obj ? __defProp2(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value, "__defNormalProp");
    __name2 = /* @__PURE__ */ __name((target, value) => __defProp2(target, "name", { value, configurable: true }), "__name");
    __publicField = /* @__PURE__ */ __name((obj, key, value) => {
      __defNormalProp(obj, typeof key !== "symbol" ? key + "" : key, value);
      return value;
    }, "__publicField");
    __name(createNotImplementedError, "createNotImplementedError");
    __name2(createNotImplementedError, "createNotImplementedError");
    __name(notImplemented, "notImplemented");
    __name2(notImplemented, "notImplemented");
    __name(notImplementedClass, "notImplementedClass");
    __name2(notImplementedClass, "notImplementedClass");
    _timeOrigin = globalThis.performance?.timeOrigin ?? Date.now();
    _performanceNow = globalThis.performance?.now ? globalThis.performance.now.bind(globalThis.performance) : () => Date.now() - _timeOrigin;
    nodeTiming = {
      name: "node",
      entryType: "node",
      startTime: 0,
      duration: 0,
      nodeStart: 0,
      v8Start: 0,
      bootstrapComplete: 0,
      environment: 0,
      loopStart: 0,
      loopExit: 0,
      idleTime: 0,
      uvMetricsInfo: {
        loopCount: 0,
        events: 0,
        eventsWaiting: 0
      },
      detail: void 0,
      toJSON() {
        return this;
      }
    };
    PerformanceEntry = class {
      static {
        __name(this, "PerformanceEntry");
      }
      __unenv__ = true;
      detail;
      entryType = "event";
      name;
      startTime;
      constructor(name, options) {
        this.name = name;
        this.startTime = options?.startTime || _performanceNow();
        this.detail = options?.detail;
      }
      get duration() {
        return _performanceNow() - this.startTime;
      }
      toJSON() {
        return {
          name: this.name,
          entryType: this.entryType,
          startTime: this.startTime,
          duration: this.duration,
          detail: this.detail
        };
      }
    };
    __name2(PerformanceEntry, "PerformanceEntry");
    PerformanceMark = /* @__PURE__ */ __name2(class PerformanceMark2 extends PerformanceEntry {
      static {
        __name(this, "PerformanceMark2");
      }
      entryType = "mark";
      constructor() {
        super(...arguments);
      }
      get duration() {
        return 0;
      }
    }, "PerformanceMark");
    PerformanceMeasure = class extends PerformanceEntry {
      static {
        __name(this, "PerformanceMeasure");
      }
      entryType = "measure";
    };
    __name2(PerformanceMeasure, "PerformanceMeasure");
    PerformanceResourceTiming = class extends PerformanceEntry {
      static {
        __name(this, "PerformanceResourceTiming");
      }
      entryType = "resource";
      serverTiming = [];
      connectEnd = 0;
      connectStart = 0;
      decodedBodySize = 0;
      domainLookupEnd = 0;
      domainLookupStart = 0;
      encodedBodySize = 0;
      fetchStart = 0;
      initiatorType = "";
      name = "";
      nextHopProtocol = "";
      redirectEnd = 0;
      redirectStart = 0;
      requestStart = 0;
      responseEnd = 0;
      responseStart = 0;
      secureConnectionStart = 0;
      startTime = 0;
      transferSize = 0;
      workerStart = 0;
      responseStatus = 0;
    };
    __name2(PerformanceResourceTiming, "PerformanceResourceTiming");
    PerformanceObserverEntryList = class {
      static {
        __name(this, "PerformanceObserverEntryList");
      }
      __unenv__ = true;
      getEntries() {
        return [];
      }
      getEntriesByName(_name, _type) {
        return [];
      }
      getEntriesByType(type) {
        return [];
      }
    };
    __name2(PerformanceObserverEntryList, "PerformanceObserverEntryList");
    Performance = class {
      static {
        __name(this, "Performance");
      }
      __unenv__ = true;
      timeOrigin = _timeOrigin;
      eventCounts = /* @__PURE__ */ new Map();
      _entries = [];
      _resourceTimingBufferSize = 0;
      navigation = void 0;
      timing = void 0;
      timerify(_fn, _options) {
        throw createNotImplementedError("Performance.timerify");
      }
      get nodeTiming() {
        return nodeTiming;
      }
      eventLoopUtilization() {
        return {};
      }
      markResourceTiming() {
        return new PerformanceResourceTiming("");
      }
      onresourcetimingbufferfull = null;
      now() {
        if (this.timeOrigin === _timeOrigin) {
          return _performanceNow();
        }
        return Date.now() - this.timeOrigin;
      }
      clearMarks(markName) {
        this._entries = markName ? this._entries.filter((e) => e.name !== markName) : this._entries.filter((e) => e.entryType !== "mark");
      }
      clearMeasures(measureName) {
        this._entries = measureName ? this._entries.filter((e) => e.name !== measureName) : this._entries.filter((e) => e.entryType !== "measure");
      }
      clearResourceTimings() {
        this._entries = this._entries.filter((e) => e.entryType !== "resource" || e.entryType !== "navigation");
      }
      getEntries() {
        return this._entries;
      }
      getEntriesByName(name, type) {
        return this._entries.filter((e) => e.name === name && (!type || e.entryType === type));
      }
      getEntriesByType(type) {
        return this._entries.filter((e) => e.entryType === type);
      }
      mark(name, options) {
        const entry = new PerformanceMark(name, options);
        this._entries.push(entry);
        return entry;
      }
      measure(measureName, startOrMeasureOptions, endMark) {
        let start;
        let end;
        if (typeof startOrMeasureOptions === "string") {
          start = this.getEntriesByName(startOrMeasureOptions, "mark")[0]?.startTime;
          end = this.getEntriesByName(endMark, "mark")[0]?.startTime;
        } else {
          start = Number.parseFloat(startOrMeasureOptions?.start) || this.now();
          end = Number.parseFloat(startOrMeasureOptions?.end) || this.now();
        }
        const entry = new PerformanceMeasure(measureName, {
          startTime: start,
          detail: {
            start,
            end
          }
        });
        this._entries.push(entry);
        return entry;
      }
      setResourceTimingBufferSize(maxSize) {
        this._resourceTimingBufferSize = maxSize;
      }
      addEventListener(type, listener, options) {
        throw createNotImplementedError("Performance.addEventListener");
      }
      removeEventListener(type, listener, options) {
        throw createNotImplementedError("Performance.removeEventListener");
      }
      dispatchEvent(event) {
        throw createNotImplementedError("Performance.dispatchEvent");
      }
      toJSON() {
        return this;
      }
    };
    __name2(Performance, "Performance");
    PerformanceObserver = class {
      static {
        __name(this, "PerformanceObserver");
      }
      __unenv__ = true;
      _callback = null;
      constructor(callback) {
        this._callback = callback;
      }
      takeRecords() {
        return [];
      }
      disconnect() {
        throw createNotImplementedError("PerformanceObserver.disconnect");
      }
      observe(options) {
        throw createNotImplementedError("PerformanceObserver.observe");
      }
      bind(fn) {
        return fn;
      }
      runInAsyncScope(fn, thisArg, ...args) {
        return fn.call(thisArg, ...args);
      }
      asyncId() {
        return 0;
      }
      triggerAsyncId() {
        return 0;
      }
      emitDestroy() {
        return this;
      }
    };
    __name2(PerformanceObserver, "PerformanceObserver");
    __publicField(PerformanceObserver, "supportedEntryTypes", []);
    performance = globalThis.performance && "addEventListener" in globalThis.performance ? globalThis.performance : new Performance();
    globalThis.performance = performance;
    globalThis.Performance = Performance;
    globalThis.PerformanceEntry = PerformanceEntry;
    globalThis.PerformanceMark = PerformanceMark;
    globalThis.PerformanceMeasure = PerformanceMeasure;
    globalThis.PerformanceObserver = PerformanceObserver;
    globalThis.PerformanceObserverEntryList = PerformanceObserverEntryList;
    globalThis.PerformanceResourceTiming = PerformanceResourceTiming;
    noop_default = Object.assign(() => {
    }, { __unenv__: true });
    _console = globalThis.console;
    _ignoreErrors = true;
    _stderr = new Writable2();
    _stdout = new Writable2();
    log = _console?.log ?? noop_default;
    info = _console?.info ?? log;
    trace = _console?.trace ?? info;
    debug = _console?.debug ?? log;
    table = _console?.table ?? log;
    error = _console?.error ?? log;
    warn = _console?.warn ?? error;
    createTask = _console?.createTask ?? /* @__PURE__ */ notImplemented("console.createTask");
    clear = _console?.clear ?? noop_default;
    count = _console?.count ?? noop_default;
    countReset = _console?.countReset ?? noop_default;
    dir = _console?.dir ?? noop_default;
    dirxml = _console?.dirxml ?? noop_default;
    group = _console?.group ?? noop_default;
    groupEnd = _console?.groupEnd ?? noop_default;
    groupCollapsed = _console?.groupCollapsed ?? noop_default;
    profile = _console?.profile ?? noop_default;
    profileEnd = _console?.profileEnd ?? noop_default;
    time = _console?.time ?? noop_default;
    timeEnd = _console?.timeEnd ?? noop_default;
    timeLog = _console?.timeLog ?? noop_default;
    timeStamp = _console?.timeStamp ?? noop_default;
    Console = _console?.Console ?? /* @__PURE__ */ notImplementedClass("console.Console");
    _times = /* @__PURE__ */ new Map();
    _stdoutErrorHandler = noop_default;
    _stderrErrorHandler = noop_default;
    workerdConsole = globalThis["console"];
    ({
      assert,
      clear: clear2,
      context: (
        // @ts-expect-error undocumented public API
        context
      ),
      count: count2,
      countReset: countReset2,
      createTask: createTask2,
      debug: debug2,
      dir: dir2,
      dirxml: dirxml2,
      error: error2,
      group: group2,
      groupCollapsed: groupCollapsed2,
      groupEnd: groupEnd2,
      info: info2,
      log: log2,
      profile: profile2,
      profileEnd: profileEnd2,
      table: table2,
      time: time2,
      timeEnd: timeEnd2,
      timeLog: timeLog2,
      timeStamp: timeStamp2,
      trace: trace2,
      warn: warn2
    } = workerdConsole);
    Object.assign(workerdConsole, {
      Console,
      _ignoreErrors,
      _stderr,
      _stderrErrorHandler,
      _stdout,
      _stdoutErrorHandler,
      _times
    });
    console_default = workerdConsole;
    globalThis.console = console_default;
    hrtime = /* @__PURE__ */ Object.assign(/* @__PURE__ */ __name2(/* @__PURE__ */ __name(function hrtime2(startTime) {
      const now = Date.now();
      const seconds = Math.trunc(now / 1e3);
      const nanos = now % 1e3 * 1e6;
      if (startTime) {
        let diffSeconds = seconds - startTime[0];
        let diffNanos = nanos - startTime[0];
        if (diffNanos < 0) {
          diffSeconds = diffSeconds - 1;
          diffNanos = 1e9 + diffNanos;
        }
        return [diffSeconds, diffNanos];
      }
      return [seconds, nanos];
    }, "hrtime2"), "hrtime"), { bigint: /* @__PURE__ */ __name2(/* @__PURE__ */ __name(function bigint() {
      return BigInt(Date.now() * 1e6);
    }, "bigint"), "bigint") });
    ReadStream = class extends Socket {
      static {
        __name(this, "ReadStream");
      }
      fd;
      constructor(fd) {
        super();
        this.fd = fd;
      }
      isRaw = false;
      setRawMode(mode) {
        this.isRaw = mode;
        return this;
      }
      isTTY = false;
    };
    __name2(ReadStream, "ReadStream");
    WriteStream = class extends Socket2 {
      static {
        __name(this, "WriteStream");
      }
      fd;
      constructor(fd) {
        super();
        this.fd = fd;
      }
      clearLine(dir3, callback) {
        callback && callback();
        return false;
      }
      clearScreenDown(callback) {
        callback && callback();
        return false;
      }
      cursorTo(x, y, callback) {
        callback && typeof callback === "function" && callback();
        return false;
      }
      moveCursor(dx, dy, callback) {
        callback && callback();
        return false;
      }
      getColorDepth(env2) {
        return 1;
      }
      hasColors(count3, env2) {
        return false;
      }
      getWindowSize() {
        return [this.columns, this.rows];
      }
      columns = 80;
      rows = 24;
      isTTY = false;
    };
    __name2(WriteStream, "WriteStream");
    Process = class extends EventEmitter {
      static {
        __name(this, "Process");
      }
      env;
      hrtime;
      nextTick;
      constructor(impl) {
        super();
        this.env = impl.env;
        this.hrtime = impl.hrtime;
        this.nextTick = impl.nextTick;
        for (const prop of [...Object.getOwnPropertyNames(Process.prototype), ...Object.getOwnPropertyNames(EventEmitter.prototype)]) {
          const value = this[prop];
          if (typeof value === "function") {
            this[prop] = value.bind(this);
          }
        }
      }
      emitWarning(warning, type, code) {
        console.warn(`${code ? `[${code}] ` : ""}${type ? `${type}: ` : ""}${warning}`);
      }
      emit(...args) {
        return super.emit(...args);
      }
      listeners(eventName) {
        return super.listeners(eventName);
      }
      #stdin;
      #stdout;
      #stderr;
      get stdin() {
        return this.#stdin ??= new ReadStream(0);
      }
      get stdout() {
        return this.#stdout ??= new WriteStream(1);
      }
      get stderr() {
        return this.#stderr ??= new WriteStream(2);
      }
      #cwd = "/";
      chdir(cwd2) {
        this.#cwd = cwd2;
      }
      cwd() {
        return this.#cwd;
      }
      arch = "";
      platform = "";
      argv = [];
      argv0 = "";
      execArgv = [];
      execPath = "";
      title = "";
      pid = 200;
      ppid = 100;
      get version() {
        return "";
      }
      get versions() {
        return {};
      }
      get allowedNodeEnvironmentFlags() {
        return /* @__PURE__ */ new Set();
      }
      get sourceMapsEnabled() {
        return false;
      }
      get debugPort() {
        return 0;
      }
      get throwDeprecation() {
        return false;
      }
      get traceDeprecation() {
        return false;
      }
      get features() {
        return {};
      }
      get release() {
        return {};
      }
      get connected() {
        return false;
      }
      get config() {
        return {};
      }
      get moduleLoadList() {
        return [];
      }
      constrainedMemory() {
        return 0;
      }
      availableMemory() {
        return 0;
      }
      uptime() {
        return 0;
      }
      resourceUsage() {
        return {};
      }
      ref() {
      }
      unref() {
      }
      umask() {
        throw createNotImplementedError("process.umask");
      }
      getBuiltinModule() {
        return void 0;
      }
      getActiveResourcesInfo() {
        throw createNotImplementedError("process.getActiveResourcesInfo");
      }
      exit() {
        throw createNotImplementedError("process.exit");
      }
      reallyExit() {
        throw createNotImplementedError("process.reallyExit");
      }
      kill() {
        throw createNotImplementedError("process.kill");
      }
      abort() {
        throw createNotImplementedError("process.abort");
      }
      dlopen() {
        throw createNotImplementedError("process.dlopen");
      }
      setSourceMapsEnabled() {
        throw createNotImplementedError("process.setSourceMapsEnabled");
      }
      loadEnvFile() {
        throw createNotImplementedError("process.loadEnvFile");
      }
      disconnect() {
        throw createNotImplementedError("process.disconnect");
      }
      cpuUsage() {
        throw createNotImplementedError("process.cpuUsage");
      }
      setUncaughtExceptionCaptureCallback() {
        throw createNotImplementedError("process.setUncaughtExceptionCaptureCallback");
      }
      hasUncaughtExceptionCaptureCallback() {
        throw createNotImplementedError("process.hasUncaughtExceptionCaptureCallback");
      }
      initgroups() {
        throw createNotImplementedError("process.initgroups");
      }
      openStdin() {
        throw createNotImplementedError("process.openStdin");
      }
      assert() {
        throw createNotImplementedError("process.assert");
      }
      binding() {
        throw createNotImplementedError("process.binding");
      }
      permission = { has: /* @__PURE__ */ notImplemented("process.permission.has") };
      report = {
        directory: "",
        filename: "",
        signal: "SIGUSR2",
        compact: false,
        reportOnFatalError: false,
        reportOnSignal: false,
        reportOnUncaughtException: false,
        getReport: /* @__PURE__ */ notImplemented("process.report.getReport"),
        writeReport: /* @__PURE__ */ notImplemented("process.report.writeReport")
      };
      finalization = {
        register: /* @__PURE__ */ notImplemented("process.finalization.register"),
        unregister: /* @__PURE__ */ notImplemented("process.finalization.unregister"),
        registerBeforeExit: /* @__PURE__ */ notImplemented("process.finalization.registerBeforeExit")
      };
      memoryUsage = Object.assign(() => ({
        arrayBuffers: 0,
        rss: 0,
        external: 0,
        heapTotal: 0,
        heapUsed: 0
      }), { rss: /* @__PURE__ */ __name(() => 0, "rss") });
      mainModule = void 0;
      domain = void 0;
      send = void 0;
      exitCode = void 0;
      channel = void 0;
      getegid = void 0;
      geteuid = void 0;
      getgid = void 0;
      getgroups = void 0;
      getuid = void 0;
      setegid = void 0;
      seteuid = void 0;
      setgid = void 0;
      setgroups = void 0;
      setuid = void 0;
      _events = void 0;
      _eventsCount = void 0;
      _exiting = void 0;
      _maxListeners = void 0;
      _debugEnd = void 0;
      _debugProcess = void 0;
      _fatalException = void 0;
      _getActiveHandles = void 0;
      _getActiveRequests = void 0;
      _kill = void 0;
      _preload_modules = void 0;
      _rawDebug = void 0;
      _startProfilerIdleNotifier = void 0;
      _stopProfilerIdleNotifier = void 0;
      _tickCallback = void 0;
      _disconnect = void 0;
      _handleQueue = void 0;
      _pendingMessage = void 0;
      _channel = void 0;
      _send = void 0;
      _linkedBinding = void 0;
    };
    __name2(Process, "Process");
    globalProcess = globalThis["process"];
    getBuiltinModule = globalProcess.getBuiltinModule;
    ({ exit, platform, nextTick } = getBuiltinModule(
      "node:process"
    ));
    unenvProcess = new Process({
      env: globalProcess.env,
      hrtime,
      nextTick
    });
    ({
      abort,
      addListener,
      allowedNodeEnvironmentFlags,
      hasUncaughtExceptionCaptureCallback,
      setUncaughtExceptionCaptureCallback,
      loadEnvFile,
      sourceMapsEnabled,
      arch,
      argv,
      argv0,
      chdir,
      config,
      connected,
      constrainedMemory,
      availableMemory,
      cpuUsage,
      cwd,
      debugPort,
      dlopen,
      disconnect,
      emit,
      emitWarning,
      env,
      eventNames,
      execArgv,
      execPath,
      finalization,
      features,
      getActiveResourcesInfo,
      getMaxListeners,
      hrtime: hrtime3,
      kill,
      listeners,
      listenerCount,
      memoryUsage,
      on,
      off,
      once,
      pid,
      ppid,
      prependListener,
      prependOnceListener,
      rawListeners,
      release,
      removeAllListeners,
      removeListener,
      report,
      resourceUsage,
      setMaxListeners,
      setSourceMapsEnabled,
      stderr,
      stdin,
      stdout,
      title,
      throwDeprecation,
      traceDeprecation,
      umask,
      uptime,
      version,
      versions,
      domain,
      initgroups,
      moduleLoadList,
      reallyExit,
      openStdin,
      assert: assert2,
      binding,
      send,
      exitCode,
      channel,
      getegid,
      geteuid,
      getgid,
      getgroups,
      getuid,
      setegid,
      seteuid,
      setgid,
      setgroups,
      setuid,
      permission,
      mainModule,
      _events,
      _eventsCount,
      _exiting,
      _maxListeners,
      _debugEnd,
      _debugProcess,
      _fatalException,
      _getActiveHandles,
      _getActiveRequests,
      _kill,
      _preload_modules,
      _rawDebug,
      _startProfilerIdleNotifier,
      _stopProfilerIdleNotifier,
      _tickCallback,
      _disconnect,
      _handleQueue,
      _pendingMessage,
      _channel,
      _send,
      _linkedBinding
    } = unenvProcess);
    _process = {
      abort,
      addListener,
      allowedNodeEnvironmentFlags,
      hasUncaughtExceptionCaptureCallback,
      setUncaughtExceptionCaptureCallback,
      loadEnvFile,
      sourceMapsEnabled,
      arch,
      argv,
      argv0,
      chdir,
      config,
      connected,
      constrainedMemory,
      availableMemory,
      cpuUsage,
      cwd,
      debugPort,
      dlopen,
      disconnect,
      emit,
      emitWarning,
      env,
      eventNames,
      execArgv,
      execPath,
      exit,
      finalization,
      features,
      getBuiltinModule,
      getActiveResourcesInfo,
      getMaxListeners,
      hrtime: hrtime3,
      kill,
      listeners,
      listenerCount,
      memoryUsage,
      nextTick,
      on,
      off,
      once,
      pid,
      platform,
      ppid,
      prependListener,
      prependOnceListener,
      rawListeners,
      release,
      removeAllListeners,
      removeListener,
      report,
      resourceUsage,
      setMaxListeners,
      setSourceMapsEnabled,
      stderr,
      stdin,
      stdout,
      title,
      throwDeprecation,
      traceDeprecation,
      umask,
      uptime,
      version,
      versions,
      // @ts-expect-error old API
      domain,
      initgroups,
      moduleLoadList,
      reallyExit,
      openStdin,
      assert: assert2,
      binding,
      send,
      exitCode,
      channel,
      getegid,
      geteuid,
      getgid,
      getgroups,
      getuid,
      setegid,
      seteuid,
      setgid,
      setgroups,
      setuid,
      permission,
      mainModule,
      _events,
      _eventsCount,
      _exiting,
      _maxListeners,
      _debugEnd,
      _debugProcess,
      _fatalException,
      _getActiveHandles,
      _getActiveRequests,
      _kill,
      _preload_modules,
      _rawDebug,
      _startProfilerIdleNotifier,
      _stopProfilerIdleNotifier,
      _tickCallback,
      _disconnect,
      _handleQueue,
      _pendingMessage,
      _channel,
      _send,
      _linkedBinding
    };
    process_default = _process;
    globalThis.process = process_default;
    __name(getKV, "getKV");
    __name2(getKV, "getKV");
    APP_CONFIG = {
      name: "Pars Proxy Panel",
      tagline: "Ethereal Pastel Encrypted DNS & Multi-Protocol Proxy",
      version: "5.2.7",
      // bk_* is the Pars Proxy cookie; wd_session is still accepted so sessions
      // issued before the rename keep working until they expire.
      cookieName: "bk_session",
      legacyCookieName: "wd_session",
      // No defaultJwtSecret here on purpose: a signing key committed to a
      // public repo is a master key to every deployment that uses it.
      defaultDevPassword: "parsproxy-setup",
      // Development channel, surfaced in the sidebar and on the login page so
      // operators know where updates and support actually come from.
      telegramChannel: "https://t.me/matixnet",
      sessionMaxAgeSeconds: 60 * 60 * 24 * 7,
      // 7 days
      defaultProxyPath: "/pars-ws",
      defaultDohUpstream: "https://cloudflare-dns.com/dns-query",
      defaultWarpPeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    };
    KV_KEYS = {
      adminPassword: "config:admin_password",
      jwtSecret: "config:jwt_secret",
      settings: "config:settings",
      vlessUuid: "config:vless_uuid",
      trojanPassword: "config:trojan_password",
      proxyPath: "config:proxy_path",
      proxyIp: "config:proxy_ip",
      relayIp: "config:relay_ip",
      settingsSnapshot: "config:settings_snapshot",
      nat64Prefixes: "config:nat64_prefixes",
      subToken: "config:sub_token",
      dnsDoH: "config:dns_doh",
      allowLANConnection: "config:allow_lan_connection",
      fragmentEnabled: "config:fragment_enabled",
      fragmentPackets: "config:fragment_packets",
      fragmentLength: "config:fragment_length",
      fragmentInterval: "config:fragment_interval",
      routingPreset: "config:routing_preset",
      warpPrivateKey: "config:warp_private_key",
      warpPeerPublicKey: "config:warp_peer_public_key",
      warpIPv6: "config:warp_ipv6",
      warpReserved: "config:warp_reserved",
      // Warp Pro & AmneziaWG
      warpProEnabled: "config:warp_pro_enabled",
      warpAmneziaVersion: "config:warp_amnezia_version",
      warpNoiseCount: "config:warp_noise_count",
      warpNoiseMin: "config:warp_noise_min",
      warpNoiseMax: "config:warp_noise_max",
      warpNoiseDelay: "config:warp_noise_delay",
      warpAmneziaS1: "config:warp_amnezia_s1",
      warpAmneziaS2: "config:warp_amnezia_s2",
      warpAmneziaH1: "config:warp_amnezia_h1",
      warpAmneziaH2: "config:warp_amnezia_h2",
      warpAmneziaH3: "config:warp_amnezia_h3",
      warpAmneziaH4: "config:warp_amnezia_h4",
      // Chain Proxy
      chainEnabled: "config:chain_enabled",
      chainType: "config:chain_type",
      chainAddress: "config:chain_address",
      chainPort: "config:chain_port",
      chainAuth: "config:chain_auth",
      chainPath: "config:chain_path",
      chainSecurity: "config:chain_security",
      chainTransport: "config:chain_transport",
      chainSni: "config:chain_sni",
      chainHost: "config:chain_host",
      // Node Share
      nodeShareToken: "config:node_share_token",
      // Domain Fronting
      domainFrontingEnabled: "config:domain_fronting_enabled",
      frontingSni: "config:fronting_sni",
      frontingHost: "config:fronting_host",
      frontingCleanIps: "config:fronting_clean_ips",
      // Static IP Pool
      staticIpList: "config:static_ip_list",
      // OpenVPN
      openvpnEnabled: "config:openvpn_enabled",
      openvpnPort: "config:openvpn_port",
      openvpnProto: "config:openvpn_proto",
      openvpnCipher: "config:openvpn_cipher",
      // AnyTLS
      anytlsFingerprint: "config:anytls_fingerprint",
      anytlsAlpn: "config:anytls_alpn",
      // XHTTP & HTTP Upgrade
      xhttpEnabled: "config:xhttp_enabled",
      xhttpPath: "config:xhttp_path",
      xhttpMode: "config:xhttp_mode",
      httpUpgradeEnabled: "config:http_upgrade_enabled",
      // Shadowsocks
      ssEnabled: "config:ss_enabled",
      ssPassword: "config:ss_password",
      ssMethod: "config:ss_method",
      // Custom DNS
      dnsCustom: "config:dns_custom",
      clientDnsSettings: "config:client_dns",
      // Client TLS (anti-DPI presets)
      tlsFingerprint: "config:tls_fingerprint",
      echConfigList: "config:ech_config_list",
      finalMask: "config:final_mask",
      cipherSuites: "config:cipher_suites"
    };
    __name(generateRandomToken, "generateRandomToken");
    __name2(generateRandomToken, "generateRandomToken");
    __name(generateRandomPassword, "generateRandomPassword");
    __name2(generateRandomPassword, "generateRandomPassword");
    cachedSettings = null;
    cachedSettingsTimestamp = 0;
    CACHE_TTL_MS = 3e4;
    __name(invalidateSettingsCache, "invalidateSettingsCache");
    __name2(invalidateSettingsCache, "invalidateSettingsCache");
    __name(getOrInitSettings, "getOrInitSettings");
    __name2(getOrInitSettings, "getOrInitSettings");
    __name(handleHealth, "handleHealth");
    __name2(handleHealth, "handleHealth");
    __name(handleProxyDebug, "handleProxyDebug");
    __name2(handleProxyDebug, "handleProxyDebug");
    webcrypto_default = crypto;
    isCryptoKey = /* @__PURE__ */ __name2((key) => key instanceof CryptoKey, "isCryptoKey");
    encoder = new TextEncoder();
    decoder = new TextDecoder();
    MAX_INT32 = 2 ** 32;
    __name(concat, "concat");
    __name2(concat, "concat");
    encodeBase64 = /* @__PURE__ */ __name2((input) => {
      let unencoded = input;
      if (typeof unencoded === "string") {
        unencoded = encoder.encode(unencoded);
      }
      const CHUNK_SIZE = 32768;
      const arr = [];
      for (let i = 0; i < unencoded.length; i += CHUNK_SIZE) {
        arr.push(String.fromCharCode.apply(null, unencoded.subarray(i, i + CHUNK_SIZE)));
      }
      return btoa(arr.join(""));
    }, "encodeBase64");
    encode = /* @__PURE__ */ __name2((input) => {
      return encodeBase64(input).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    }, "encode");
    decodeBase64 = /* @__PURE__ */ __name2((encoded) => {
      const binary = atob(encoded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    }, "decodeBase64");
    decode = /* @__PURE__ */ __name2((input) => {
      let encoded = input;
      if (encoded instanceof Uint8Array) {
        encoded = decoder.decode(encoded);
      }
      encoded = encoded.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
      try {
        return decodeBase64(encoded);
      } catch {
        throw new TypeError("The input to be decoded is not correctly encoded.");
      }
    }, "decode");
    JOSEError = class extends Error {
      static {
        __name(this, "JOSEError");
      }
      constructor(message2, options) {
        super(message2, options);
        this.code = "ERR_JOSE_GENERIC";
        this.name = this.constructor.name;
        Error.captureStackTrace?.(this, this.constructor);
      }
    };
    __name2(JOSEError, "JOSEError");
    JOSEError.code = "ERR_JOSE_GENERIC";
    JWTClaimValidationFailed = class extends JOSEError {
      static {
        __name(this, "JWTClaimValidationFailed");
      }
      constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
        super(message2, { cause: { claim, reason, payload } });
        this.code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
        this.claim = claim;
        this.reason = reason;
        this.payload = payload;
      }
    };
    __name2(JWTClaimValidationFailed, "JWTClaimValidationFailed");
    JWTClaimValidationFailed.code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
    JWTExpired = class extends JOSEError {
      static {
        __name(this, "JWTExpired");
      }
      constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
        super(message2, { cause: { claim, reason, payload } });
        this.code = "ERR_JWT_EXPIRED";
        this.claim = claim;
        this.reason = reason;
        this.payload = payload;
      }
    };
    __name2(JWTExpired, "JWTExpired");
    JWTExpired.code = "ERR_JWT_EXPIRED";
    JOSEAlgNotAllowed = class extends JOSEError {
      static {
        __name(this, "JOSEAlgNotAllowed");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JOSE_ALG_NOT_ALLOWED";
      }
    };
    __name2(JOSEAlgNotAllowed, "JOSEAlgNotAllowed");
    JOSEAlgNotAllowed.code = "ERR_JOSE_ALG_NOT_ALLOWED";
    JOSENotSupported = class extends JOSEError {
      static {
        __name(this, "JOSENotSupported");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JOSE_NOT_SUPPORTED";
      }
    };
    __name2(JOSENotSupported, "JOSENotSupported");
    JOSENotSupported.code = "ERR_JOSE_NOT_SUPPORTED";
    JWEDecryptionFailed = class extends JOSEError {
      static {
        __name(this, "JWEDecryptionFailed");
      }
      constructor(message2 = "decryption operation failed", options) {
        super(message2, options);
        this.code = "ERR_JWE_DECRYPTION_FAILED";
      }
    };
    __name2(JWEDecryptionFailed, "JWEDecryptionFailed");
    JWEDecryptionFailed.code = "ERR_JWE_DECRYPTION_FAILED";
    JWEInvalid = class extends JOSEError {
      static {
        __name(this, "JWEInvalid");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JWE_INVALID";
      }
    };
    __name2(JWEInvalid, "JWEInvalid");
    JWEInvalid.code = "ERR_JWE_INVALID";
    JWSInvalid = class extends JOSEError {
      static {
        __name(this, "JWSInvalid");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JWS_INVALID";
      }
    };
    __name2(JWSInvalid, "JWSInvalid");
    JWSInvalid.code = "ERR_JWS_INVALID";
    JWTInvalid = class extends JOSEError {
      static {
        __name(this, "JWTInvalid");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JWT_INVALID";
      }
    };
    __name2(JWTInvalid, "JWTInvalid");
    JWTInvalid.code = "ERR_JWT_INVALID";
    JWKInvalid = class extends JOSEError {
      static {
        __name(this, "JWKInvalid");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JWK_INVALID";
      }
    };
    __name2(JWKInvalid, "JWKInvalid");
    JWKInvalid.code = "ERR_JWK_INVALID";
    JWKSInvalid = class extends JOSEError {
      static {
        __name(this, "JWKSInvalid");
      }
      constructor() {
        super(...arguments);
        this.code = "ERR_JWKS_INVALID";
      }
    };
    __name2(JWKSInvalid, "JWKSInvalid");
    JWKSInvalid.code = "ERR_JWKS_INVALID";
    JWKSNoMatchingKey = class extends JOSEError {
      static {
        __name(this, "JWKSNoMatchingKey");
      }
      constructor(message2 = "no applicable key found in the JSON Web Key Set", options) {
        super(message2, options);
        this.code = "ERR_JWKS_NO_MATCHING_KEY";
      }
    };
    __name2(JWKSNoMatchingKey, "JWKSNoMatchingKey");
    JWKSNoMatchingKey.code = "ERR_JWKS_NO_MATCHING_KEY";
    JWKSMultipleMatchingKeys = class extends JOSEError {
      static {
        __name(this, "JWKSMultipleMatchingKeys");
      }
      constructor(message2 = "multiple matching keys found in the JSON Web Key Set", options) {
        super(message2, options);
        this.code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
      }
    };
    __name2(JWKSMultipleMatchingKeys, "JWKSMultipleMatchingKeys");
    JWKSMultipleMatchingKeys.code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
    JWKSTimeout = class extends JOSEError {
      static {
        __name(this, "JWKSTimeout");
      }
      constructor(message2 = "request timed out", options) {
        super(message2, options);
        this.code = "ERR_JWKS_TIMEOUT";
      }
    };
    __name2(JWKSTimeout, "JWKSTimeout");
    JWKSTimeout.code = "ERR_JWKS_TIMEOUT";
    JWSSignatureVerificationFailed = class extends JOSEError {
      static {
        __name(this, "JWSSignatureVerificationFailed");
      }
      constructor(message2 = "signature verification failed", options) {
        super(message2, options);
        this.code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
      }
    };
    __name2(JWSSignatureVerificationFailed, "JWSSignatureVerificationFailed");
    JWSSignatureVerificationFailed.code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
    __name(unusable, "unusable");
    __name2(unusable, "unusable");
    __name(isAlgorithm, "isAlgorithm");
    __name2(isAlgorithm, "isAlgorithm");
    __name(getHashLength, "getHashLength");
    __name2(getHashLength, "getHashLength");
    __name(getNamedCurve, "getNamedCurve");
    __name2(getNamedCurve, "getNamedCurve");
    __name(checkUsage, "checkUsage");
    __name2(checkUsage, "checkUsage");
    __name(checkSigCryptoKey, "checkSigCryptoKey");
    __name2(checkSigCryptoKey, "checkSigCryptoKey");
    __name(message, "message");
    __name2(message, "message");
    invalid_key_input_default = /* @__PURE__ */ __name2((actual, ...types2) => {
      return message("Key must be ", actual, ...types2);
    }, "default");
    __name(withAlg, "withAlg");
    __name2(withAlg, "withAlg");
    is_key_like_default = /* @__PURE__ */ __name2((key) => {
      if (isCryptoKey(key)) {
        return true;
      }
      return key?.[Symbol.toStringTag] === "KeyObject";
    }, "default");
    types = ["CryptoKey"];
    isDisjoint = /* @__PURE__ */ __name2((...headers) => {
      const sources = headers.filter(Boolean);
      if (sources.length === 0 || sources.length === 1) {
        return true;
      }
      let acc;
      for (const header of sources) {
        const parameters = Object.keys(header);
        if (!acc || acc.size === 0) {
          acc = new Set(parameters);
          continue;
        }
        for (const parameter of parameters) {
          if (acc.has(parameter)) {
            return false;
          }
          acc.add(parameter);
        }
      }
      return true;
    }, "isDisjoint");
    is_disjoint_default = isDisjoint;
    __name(isObjectLike, "isObjectLike");
    __name2(isObjectLike, "isObjectLike");
    __name(isObject, "isObject");
    __name2(isObject, "isObject");
    check_key_length_default = /* @__PURE__ */ __name2((alg, key) => {
      if (alg.startsWith("RS") || alg.startsWith("PS")) {
        const { modulusLength } = key.algorithm;
        if (typeof modulusLength !== "number" || modulusLength < 2048) {
          throw new TypeError(`${alg} requires key modulusLength to be 2048 bits or larger`);
        }
      }
    }, "default");
    __name(isJWK, "isJWK");
    __name2(isJWK, "isJWK");
    __name(isPrivateJWK, "isPrivateJWK");
    __name2(isPrivateJWK, "isPrivateJWK");
    __name(isPublicJWK, "isPublicJWK");
    __name2(isPublicJWK, "isPublicJWK");
    __name(isSecretJWK, "isSecretJWK");
    __name2(isSecretJWK, "isSecretJWK");
    __name(subtleMapping, "subtleMapping");
    __name2(subtleMapping, "subtleMapping");
    parse = /* @__PURE__ */ __name2(async (jwk) => {
      if (!jwk.alg) {
        throw new TypeError('"alg" argument is required when "jwk.alg" is not present');
      }
      const { algorithm, keyUsages } = subtleMapping(jwk);
      const rest = [
        algorithm,
        jwk.ext ?? false,
        jwk.key_ops ?? keyUsages
      ];
      const keyData = { ...jwk };
      delete keyData.alg;
      delete keyData.use;
      return webcrypto_default.subtle.importKey("jwk", keyData, ...rest);
    }, "parse");
    jwk_to_key_default = parse;
    exportKeyValue = /* @__PURE__ */ __name2((k) => decode(k), "exportKeyValue");
    isKeyObject = /* @__PURE__ */ __name2((key) => {
      return key?.[Symbol.toStringTag] === "KeyObject";
    }, "isKeyObject");
    importAndCache = /* @__PURE__ */ __name2(async (cache, key, jwk, alg, freeze = false) => {
      let cached = cache.get(key);
      if (cached?.[alg]) {
        return cached[alg];
      }
      const cryptoKey = await jwk_to_key_default({ ...jwk, alg });
      if (freeze)
        Object.freeze(key);
      if (!cached) {
        cache.set(key, { [alg]: cryptoKey });
      } else {
        cached[alg] = cryptoKey;
      }
      return cryptoKey;
    }, "importAndCache");
    normalizePublicKey = /* @__PURE__ */ __name2((key, alg) => {
      if (isKeyObject(key)) {
        let jwk = key.export({ format: "jwk" });
        delete jwk.d;
        delete jwk.dp;
        delete jwk.dq;
        delete jwk.p;
        delete jwk.q;
        delete jwk.qi;
        if (jwk.k) {
          return exportKeyValue(jwk.k);
        }
        pubCache || (pubCache = /* @__PURE__ */ new WeakMap());
        return importAndCache(pubCache, key, jwk, alg);
      }
      if (isJWK(key)) {
        if (key.k)
          return decode(key.k);
        pubCache || (pubCache = /* @__PURE__ */ new WeakMap());
        const cryptoKey = importAndCache(pubCache, key, key, alg, true);
        return cryptoKey;
      }
      return key;
    }, "normalizePublicKey");
    normalizePrivateKey = /* @__PURE__ */ __name2((key, alg) => {
      if (isKeyObject(key)) {
        let jwk = key.export({ format: "jwk" });
        if (jwk.k) {
          return exportKeyValue(jwk.k);
        }
        privCache || (privCache = /* @__PURE__ */ new WeakMap());
        return importAndCache(privCache, key, jwk, alg);
      }
      if (isJWK(key)) {
        if (key.k)
          return decode(key.k);
        privCache || (privCache = /* @__PURE__ */ new WeakMap());
        const cryptoKey = importAndCache(privCache, key, key, alg, true);
        return cryptoKey;
      }
      return key;
    }, "normalizePrivateKey");
    normalize_key_default = { normalizePublicKey, normalizePrivateKey };
    __name(importJWK, "importJWK");
    __name2(importJWK, "importJWK");
    tag = /* @__PURE__ */ __name2((key) => key?.[Symbol.toStringTag], "tag");
    jwkMatchesOp = /* @__PURE__ */ __name2((alg, key, usage) => {
      if (key.use !== void 0 && key.use !== "sig") {
        throw new TypeError("Invalid key for this operation, when present its use must be sig");
      }
      if (key.key_ops !== void 0 && key.key_ops.includes?.(usage) !== true) {
        throw new TypeError(`Invalid key for this operation, when present its key_ops must include ${usage}`);
      }
      if (key.alg !== void 0 && key.alg !== alg) {
        throw new TypeError(`Invalid key for this operation, when present its alg must be ${alg}`);
      }
      return true;
    }, "jwkMatchesOp");
    symmetricTypeCheck = /* @__PURE__ */ __name2((alg, key, usage, allowJwk) => {
      if (key instanceof Uint8Array)
        return;
      if (allowJwk && isJWK(key)) {
        if (isSecretJWK(key) && jwkMatchesOp(alg, key, usage))
          return;
        throw new TypeError(`JSON Web Key for symmetric algorithms must have JWK "kty" (Key Type) equal to "oct" and the JWK "k" (Key Value) present`);
      }
      if (!is_key_like_default(key)) {
        throw new TypeError(withAlg(alg, key, ...types, "Uint8Array", allowJwk ? "JSON Web Key" : null));
      }
      if (key.type !== "secret") {
        throw new TypeError(`${tag(key)} instances for symmetric algorithms must be of type "secret"`);
      }
    }, "symmetricTypeCheck");
    asymmetricTypeCheck = /* @__PURE__ */ __name2((alg, key, usage, allowJwk) => {
      if (allowJwk && isJWK(key)) {
        switch (usage) {
          case "sign":
            if (isPrivateJWK(key) && jwkMatchesOp(alg, key, usage))
              return;
            throw new TypeError(`JSON Web Key for this operation be a private JWK`);
          case "verify":
            if (isPublicJWK(key) && jwkMatchesOp(alg, key, usage))
              return;
            throw new TypeError(`JSON Web Key for this operation be a public JWK`);
        }
      }
      if (!is_key_like_default(key)) {
        throw new TypeError(withAlg(alg, key, ...types, allowJwk ? "JSON Web Key" : null));
      }
      if (key.type === "secret") {
        throw new TypeError(`${tag(key)} instances for asymmetric algorithms must not be of type "secret"`);
      }
      if (usage === "sign" && key.type === "public") {
        throw new TypeError(`${tag(key)} instances for asymmetric algorithm signing must be of type "private"`);
      }
      if (usage === "decrypt" && key.type === "public") {
        throw new TypeError(`${tag(key)} instances for asymmetric algorithm decryption must be of type "private"`);
      }
      if (key.algorithm && usage === "verify" && key.type === "private") {
        throw new TypeError(`${tag(key)} instances for asymmetric algorithm verifying must be of type "public"`);
      }
      if (key.algorithm && usage === "encrypt" && key.type === "private") {
        throw new TypeError(`${tag(key)} instances for asymmetric algorithm encryption must be of type "public"`);
      }
    }, "asymmetricTypeCheck");
    __name(checkKeyType, "checkKeyType");
    __name2(checkKeyType, "checkKeyType");
    check_key_type_default = checkKeyType.bind(void 0, false);
    checkKeyTypeWithJwk = checkKeyType.bind(void 0, true);
    __name(validateCrit, "validateCrit");
    __name2(validateCrit, "validateCrit");
    validate_crit_default = validateCrit;
    validateAlgorithms = /* @__PURE__ */ __name2((option, algorithms) => {
      if (algorithms !== void 0 && (!Array.isArray(algorithms) || algorithms.some((s) => typeof s !== "string"))) {
        throw new TypeError(`"${option}" option must be an array of strings`);
      }
      if (!algorithms) {
        return void 0;
      }
      return new Set(algorithms);
    }, "validateAlgorithms");
    validate_algorithms_default = validateAlgorithms;
    __name(subtleDsa, "subtleDsa");
    __name2(subtleDsa, "subtleDsa");
    __name(getCryptoKey, "getCryptoKey");
    __name2(getCryptoKey, "getCryptoKey");
    verify = /* @__PURE__ */ __name2(async (alg, key, signature, data) => {
      const cryptoKey = await getCryptoKey(alg, key, "verify");
      check_key_length_default(alg, cryptoKey);
      const algorithm = subtleDsa(alg, cryptoKey.algorithm);
      try {
        return await webcrypto_default.subtle.verify(algorithm, cryptoKey, signature, data);
      } catch {
        return false;
      }
    }, "verify");
    verify_default = verify;
    __name(flattenedVerify, "flattenedVerify");
    __name2(flattenedVerify, "flattenedVerify");
    __name(compactVerify, "compactVerify");
    __name2(compactVerify, "compactVerify");
    epoch_default = /* @__PURE__ */ __name2((date) => Math.floor(date.getTime() / 1e3), "default");
    minute = 60;
    hour = minute * 60;
    day = hour * 24;
    week = day * 7;
    year = day * 365.25;
    REGEX = /^(\+|\-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)(?: (ago|from now))?$/i;
    secs_default = /* @__PURE__ */ __name2((str) => {
      const matched = REGEX.exec(str);
      if (!matched || matched[4] && matched[1]) {
        throw new TypeError("Invalid time period format");
      }
      const value = parseFloat(matched[2]);
      const unit = matched[3].toLowerCase();
      let numericDate;
      switch (unit) {
        case "sec":
        case "secs":
        case "second":
        case "seconds":
        case "s":
          numericDate = Math.round(value);
          break;
        case "minute":
        case "minutes":
        case "min":
        case "mins":
        case "m":
          numericDate = Math.round(value * minute);
          break;
        case "hour":
        case "hours":
        case "hr":
        case "hrs":
        case "h":
          numericDate = Math.round(value * hour);
          break;
        case "day":
        case "days":
        case "d":
          numericDate = Math.round(value * day);
          break;
        case "week":
        case "weeks":
        case "w":
          numericDate = Math.round(value * week);
          break;
        default:
          numericDate = Math.round(value * year);
          break;
      }
      if (matched[1] === "-" || matched[4] === "ago") {
        return -numericDate;
      }
      return numericDate;
    }, "default");
    normalizeTyp = /* @__PURE__ */ __name2((value) => value.toLowerCase().replace(/^application\//, ""), "normalizeTyp");
    checkAudiencePresence = /* @__PURE__ */ __name2((audPayload, audOption) => {
      if (typeof audPayload === "string") {
        return audOption.includes(audPayload);
      }
      if (Array.isArray(audPayload)) {
        return audOption.some(Set.prototype.has.bind(new Set(audPayload)));
      }
      return false;
    }, "checkAudiencePresence");
    jwt_claims_set_default = /* @__PURE__ */ __name2((protectedHeader, encodedPayload, options = {}) => {
      let payload;
      try {
        payload = JSON.parse(decoder.decode(encodedPayload));
      } catch {
      }
      if (!isObject(payload)) {
        throw new JWTInvalid("JWT Claims Set must be a top-level JSON object");
      }
      const { typ } = options;
      if (typ && (typeof protectedHeader.typ !== "string" || normalizeTyp(protectedHeader.typ) !== normalizeTyp(typ))) {
        throw new JWTClaimValidationFailed('unexpected "typ" JWT header value', payload, "typ", "check_failed");
      }
      const { requiredClaims = [], issuer, subject, audience, maxTokenAge } = options;
      const presenceCheck = [...requiredClaims];
      if (maxTokenAge !== void 0)
        presenceCheck.push("iat");
      if (audience !== void 0)
        presenceCheck.push("aud");
      if (subject !== void 0)
        presenceCheck.push("sub");
      if (issuer !== void 0)
        presenceCheck.push("iss");
      for (const claim of new Set(presenceCheck.reverse())) {
        if (!(claim in payload)) {
          throw new JWTClaimValidationFailed(`missing required "${claim}" claim`, payload, claim, "missing");
        }
      }
      if (issuer && !(Array.isArray(issuer) ? issuer : [issuer]).includes(payload.iss)) {
        throw new JWTClaimValidationFailed('unexpected "iss" claim value', payload, "iss", "check_failed");
      }
      if (subject && payload.sub !== subject) {
        throw new JWTClaimValidationFailed('unexpected "sub" claim value', payload, "sub", "check_failed");
      }
      if (audience && !checkAudiencePresence(payload.aud, typeof audience === "string" ? [audience] : audience)) {
        throw new JWTClaimValidationFailed('unexpected "aud" claim value', payload, "aud", "check_failed");
      }
      let tolerance;
      switch (typeof options.clockTolerance) {
        case "string":
          tolerance = secs_default(options.clockTolerance);
          break;
        case "number":
          tolerance = options.clockTolerance;
          break;
        case "undefined":
          tolerance = 0;
          break;
        default:
          throw new TypeError("Invalid clockTolerance option type");
      }
      const { currentDate } = options;
      const now = epoch_default(currentDate || /* @__PURE__ */ new Date());
      if ((payload.iat !== void 0 || maxTokenAge) && typeof payload.iat !== "number") {
        throw new JWTClaimValidationFailed('"iat" claim must be a number', payload, "iat", "invalid");
      }
      if (payload.nbf !== void 0) {
        if (typeof payload.nbf !== "number") {
          throw new JWTClaimValidationFailed('"nbf" claim must be a number', payload, "nbf", "invalid");
        }
        if (payload.nbf > now + tolerance) {
          throw new JWTClaimValidationFailed('"nbf" claim timestamp check failed', payload, "nbf", "check_failed");
        }
      }
      if (payload.exp !== void 0) {
        if (typeof payload.exp !== "number") {
          throw new JWTClaimValidationFailed('"exp" claim must be a number', payload, "exp", "invalid");
        }
        if (payload.exp <= now - tolerance) {
          throw new JWTExpired('"exp" claim timestamp check failed', payload, "exp", "check_failed");
        }
      }
      if (maxTokenAge) {
        const age = now - payload.iat;
        const max = typeof maxTokenAge === "number" ? maxTokenAge : secs_default(maxTokenAge);
        if (age - tolerance > max) {
          throw new JWTExpired('"iat" claim timestamp check failed (too far in the past)', payload, "iat", "check_failed");
        }
        if (age < 0 - tolerance) {
          throw new JWTClaimValidationFailed('"iat" claim timestamp check failed (it should be in the past)', payload, "iat", "check_failed");
        }
      }
      return payload;
    }, "default");
    __name(jwtVerify, "jwtVerify");
    __name2(jwtVerify, "jwtVerify");
    sign = /* @__PURE__ */ __name2(async (alg, key, data) => {
      const cryptoKey = await getCryptoKey(alg, key, "sign");
      check_key_length_default(alg, cryptoKey);
      const signature = await webcrypto_default.subtle.sign(subtleDsa(alg, cryptoKey.algorithm), cryptoKey, data);
      return new Uint8Array(signature);
    }, "sign");
    sign_default = sign;
    FlattenedSign = class {
      static {
        __name(this, "FlattenedSign");
      }
      constructor(payload) {
        if (!(payload instanceof Uint8Array)) {
          throw new TypeError("payload must be an instance of Uint8Array");
        }
        this._payload = payload;
      }
      setProtectedHeader(protectedHeader) {
        if (this._protectedHeader) {
          throw new TypeError("setProtectedHeader can only be called once");
        }
        this._protectedHeader = protectedHeader;
        return this;
      }
      setUnprotectedHeader(unprotectedHeader) {
        if (this._unprotectedHeader) {
          throw new TypeError("setUnprotectedHeader can only be called once");
        }
        this._unprotectedHeader = unprotectedHeader;
        return this;
      }
      async sign(key, options) {
        if (!this._protectedHeader && !this._unprotectedHeader) {
          throw new JWSInvalid("either setProtectedHeader or setUnprotectedHeader must be called before #sign()");
        }
        if (!is_disjoint_default(this._protectedHeader, this._unprotectedHeader)) {
          throw new JWSInvalid("JWS Protected and JWS Unprotected Header Parameter names must be disjoint");
        }
        const joseHeader = {
          ...this._protectedHeader,
          ...this._unprotectedHeader
        };
        const extensions = validate_crit_default(JWSInvalid, /* @__PURE__ */ new Map([["b64", true]]), options?.crit, this._protectedHeader, joseHeader);
        let b64 = true;
        if (extensions.has("b64")) {
          b64 = this._protectedHeader.b64;
          if (typeof b64 !== "boolean") {
            throw new JWSInvalid('The "b64" (base64url-encode payload) Header Parameter must be a boolean');
          }
        }
        const { alg } = joseHeader;
        if (typeof alg !== "string" || !alg) {
          throw new JWSInvalid('JWS "alg" (Algorithm) Header Parameter missing or invalid');
        }
        checkKeyTypeWithJwk(alg, key, "sign");
        let payload = this._payload;
        if (b64) {
          payload = encoder.encode(encode(payload));
        }
        let protectedHeader;
        if (this._protectedHeader) {
          protectedHeader = encoder.encode(encode(JSON.stringify(this._protectedHeader)));
        } else {
          protectedHeader = encoder.encode("");
        }
        const data = concat(protectedHeader, encoder.encode("."), payload);
        const signature = await sign_default(alg, key, data);
        const jws = {
          signature: encode(signature),
          payload: ""
        };
        if (b64) {
          jws.payload = decoder.decode(payload);
        }
        if (this._unprotectedHeader) {
          jws.header = this._unprotectedHeader;
        }
        if (this._protectedHeader) {
          jws.protected = decoder.decode(protectedHeader);
        }
        return jws;
      }
    };
    __name2(FlattenedSign, "FlattenedSign");
    CompactSign = class {
      static {
        __name(this, "CompactSign");
      }
      constructor(payload) {
        this._flattened = new FlattenedSign(payload);
      }
      setProtectedHeader(protectedHeader) {
        this._flattened.setProtectedHeader(protectedHeader);
        return this;
      }
      async sign(key, options) {
        const jws = await this._flattened.sign(key, options);
        if (jws.payload === void 0) {
          throw new TypeError("use the flattened module for creating JWS with b64: false");
        }
        return `${jws.protected}.${jws.payload}.${jws.signature}`;
      }
    };
    __name2(CompactSign, "CompactSign");
    __name(validateInput, "validateInput");
    __name2(validateInput, "validateInput");
    ProduceJWT = class {
      static {
        __name(this, "ProduceJWT");
      }
      constructor(payload = {}) {
        if (!isObject(payload)) {
          throw new TypeError("JWT Claims Set MUST be an object");
        }
        this._payload = payload;
      }
      setIssuer(issuer) {
        this._payload = { ...this._payload, iss: issuer };
        return this;
      }
      setSubject(subject) {
        this._payload = { ...this._payload, sub: subject };
        return this;
      }
      setAudience(audience) {
        this._payload = { ...this._payload, aud: audience };
        return this;
      }
      setJti(jwtId) {
        this._payload = { ...this._payload, jti: jwtId };
        return this;
      }
      setNotBefore(input) {
        if (typeof input === "number") {
          this._payload = { ...this._payload, nbf: validateInput("setNotBefore", input) };
        } else if (input instanceof Date) {
          this._payload = { ...this._payload, nbf: validateInput("setNotBefore", epoch_default(input)) };
        } else {
          this._payload = { ...this._payload, nbf: epoch_default(/* @__PURE__ */ new Date()) + secs_default(input) };
        }
        return this;
      }
      setExpirationTime(input) {
        if (typeof input === "number") {
          this._payload = { ...this._payload, exp: validateInput("setExpirationTime", input) };
        } else if (input instanceof Date) {
          this._payload = { ...this._payload, exp: validateInput("setExpirationTime", epoch_default(input)) };
        } else {
          this._payload = { ...this._payload, exp: epoch_default(/* @__PURE__ */ new Date()) + secs_default(input) };
        }
        return this;
      }
      setIssuedAt(input) {
        if (typeof input === "undefined") {
          this._payload = { ...this._payload, iat: epoch_default(/* @__PURE__ */ new Date()) };
        } else if (input instanceof Date) {
          this._payload = { ...this._payload, iat: validateInput("setIssuedAt", epoch_default(input)) };
        } else if (typeof input === "string") {
          this._payload = {
            ...this._payload,
            iat: validateInput("setIssuedAt", epoch_default(/* @__PURE__ */ new Date()) + secs_default(input))
          };
        } else {
          this._payload = { ...this._payload, iat: validateInput("setIssuedAt", input) };
        }
        return this;
      }
    };
    __name2(ProduceJWT, "ProduceJWT");
    SignJWT = class extends ProduceJWT {
      static {
        __name(this, "SignJWT");
      }
      setProtectedHeader(protectedHeader) {
        this._protectedHeader = protectedHeader;
        return this;
      }
      async sign(key, options) {
        const sig = new CompactSign(encoder.encode(JSON.stringify(this._payload)));
        sig.setProtectedHeader(this._protectedHeader);
        if (Array.isArray(this._protectedHeader?.crit) && this._protectedHeader.crit.includes("b64") && this._protectedHeader.b64 === false) {
          throw new JWTInvalid("JWTs MUST NOT use unencoded payload");
        }
        return sig.sign(key, options);
      }
    };
    __name2(SignJWT, "SignJWT");
    cachedJwtSecret = null;
    __name(getJwtSecret, "getJwtSecret");
    __name2(getJwtSecret, "getJwtSecret");
    __name(getSecretKey, "getSecretKey");
    __name2(getSecretKey, "getSecretKey");
    __name(createSessionToken, "createSessionToken");
    __name2(createSessionToken, "createSessionToken");
    __name(verifySessionToken, "verifySessionToken");
    __name2(verifySessionToken, "verifySessionToken");
    __name(parseCookies, "parseCookies");
    __name2(parseCookies, "parseCookies");
    __name(getSessionCookie, "getSessionCookie");
    __name2(getSessionCookie, "getSessionCookie");
    __name(createSessionCookie, "createSessionCookie");
    __name2(createSessionCookie, "createSessionCookie");
    __name(createClearCookie, "createClearCookie");
    __name2(createClearCookie, "createClearCookie");
    __name(constantTimeEquals, "constantTimeEquals");
    __name2(constantTimeEquals, "constantTimeEquals");
    cachedPasswordConfigured = null;
    cachedAdminPassword = null;
    __name(invalidatePasswordCache, "invalidatePasswordCache");
    __name2(invalidatePasswordCache, "invalidatePasswordCache");
    __name(hasConfiguredPassword, "hasConfiguredPassword");
    __name2(hasConfiguredPassword, "hasConfiguredPassword");
    __name(getExpectedPassword, "getExpectedPassword");
    __name2(getExpectedPassword, "getExpectedPassword");
    __name(verifyPassword, "verifyPassword");
    __name2(verifyPassword, "verifyPassword");
    __name(setPassword, "setPassword");
    __name2(setPassword, "setPassword");
    MASCOT_SVG = `<img class="html-light-logo" src="/assets/logo-dark.svg" alt="Pars Proxy"><img class="html-dark-logo" src="/assets/logo.svg" alt="Pars Proxy">`;;
    BASE_STYLES = "";;
    __name(renderPageLayout, "renderPageLayout");
    __name2(renderPageLayout, "renderPageLayout");
    __name(renderLoginPage, "renderLoginPage");
    __name2(renderLoginPage, "renderLoginPage");
    __name(renderSetupPage, "renderSetupPage");
    __name2(renderSetupPage, "renderSetupPage");
    __name(handleSetup, "handleSetup");
    __name2(handleSetup, "handleSetup");
    __name(handleLogin, "handleLogin");
    __name2(handleLogin, "handleLogin");
    __name(handleLogout, "handleLogout");
    __name2(handleLogout, "handleLogout");
    __name(renderDashboardPage, "renderDashboardPage");
    __name2(renderDashboardPage, "renderDashboardPage");
    P = (1n << 255n) - 19n;
    A24 = 121665n;
    __name(x25519, "x25519");
    __name2(x25519, "x25519");
    __name(bytesToBase64, "bytesToBase64");
    __name2(bytesToBase64, "bytesToBase64");
    __name(generateWireGuardKeyPair, "generateWireGuardKeyPair");
    __name2(generateWireGuardKeyPair, "generateWireGuardKeyPair");
    __name(parseReservedBytes, "parseReservedBytes");
    __name2(parseReservedBytes, "parseReservedBytes");
    __name(registerWarpAccount, "registerWarpAccount");
    __name2(registerWarpAccount, "registerWarpAccount");
    __name(generateRandomToken2, "generateRandomToken2");
    __name2(generateRandomToken2, "generateRandomToken");
    __name(handlePanel, "handlePanel");
    __name2(handlePanel, "handlePanel");
    __name(authorizeSubscription, "authorizeSubscription");
    __name2(authorizeSubscription, "authorizeSubscription");
    __name(buildClashChainProxy, "buildClashChainProxy");
    __name2(buildClashChainProxy, "buildClashChainProxy");
    __name(buildSingboxChainOutbound, "buildSingboxChainOutbound");
    __name2(buildSingboxChainOutbound, "buildSingboxChainOutbound");
    __name(generateOpenVpnProfile, "generateOpenVpnProfile");
    __name2(generateOpenVpnProfile, "generateOpenVpnProfile");
    __name(handleXhttpProxy, "handleXhttpProxy");
    __name2(handleXhttpProxy, "handleXhttpProxy");
    __name(handleSubscription, "handleSubscription");
    __name2(handleSubscription, "handleSubscription");
    connectImpl = null;
    __name(getConnect, "getConnect");
    __name2(getConnect, "getConnect");
    __name(bytesToUuid, "bytesToUuid");
    __name2(bytesToUuid, "bytesToUuid");
    __name(parseVlessHeader, "parseVlessHeader");
    __name2(parseVlessHeader, "parseVlessHeader");
    __name(createVlessResponseHeader, "createVlessResponseHeader");
    __name2(createVlessResponseHeader, "createVlessResponseHeader");
    __name(sha224Hex, "sha224Hex");
    __name2(sha224Hex, "sha224Hex");
    __name(isTrojanPacket, "isTrojanPacket");
    __name2(isTrojanPacket, "isTrojanPacket");
    __name(parseTrojanHeader, "parseTrojanHeader");
    __name2(parseTrojanHeader, "parseTrojanHeader");
    __name(toUint8Array, "toUint8Array");
    __name2(toUint8Array, "toUint8Array");
    __name(decodeBase64Url, "decodeBase64Url");
    __name2(decodeBase64Url, "decodeBase64Url");
    __name(extractEarlyData, "extractEarlyData");
    __name2(extractEarlyData, "extractEarlyData");
    __name(handleWebSocketProxy, "handleWebSocketProxy");
    __name2(handleWebSocketProxy, "handleWebSocketProxy");
    __name(dialHttpChain, "dialHttpChain");
    __name2(dialHttpChain, "dialHttpChain");
    __name(dialSocks5Chain, "dialSocks5Chain");
    __name2(dialSocks5Chain, "dialSocks5Chain");
    __name(establishOutboundSocket, "establishOutboundSocket");
    __name2(establishOutboundSocket, "establishOutboundSocket");
    __name(handleProxySession, "handleProxySession");
    __name2(handleProxySession, "handleProxySession");
    __name(pipeRemoteToWebSocket, "pipeRemoteToWebSocket");
    __name2(pipeRemoteToWebSocket, "pipeRemoteToWebSocket");
    __name(handleDnsQuery, "handleDnsQuery");
    __name2(handleDnsQuery, "handleDnsQuery");
    __name(handleDnsJson, "handleDnsJson");
    __name2(handleDnsJson, "handleDnsJson");
    __name(authorizeShareRequest, "authorizeShareRequest");
    __name2(authorizeShareRequest, "authorizeShareRequest");
    __name(handleNodeExport, "handleNodeExport");
    __name2(handleNodeExport, "handleNodeExport");
    __name(handleNodeImport, "handleNodeImport");
    __name2(handleNodeImport, "handleNodeImport");
    THEME_BG_DATA_URIS = {};
    src_default = {
      async fetch(request, env2, ctx) {
        return withSecurityHeaders(await handleFetch(request, env2, ctx));
      }
    };
    async function handleFetch(request, env2, ctx) {
      const url = new URL(request.url);
      const pathname = url.pathname.replace(/\/+$/, "") || "/";
      const upgrade = request.headers.get("Upgrade");
      try {
        const settings = await getOrInitSettings(env2);
        const configuredPath = settings.proxyPath.replace(/\/+$/, "") || "/wd-ws";
        const xhttpConfiguredPath = (settings.xhttpPath || "/bk-xhttp").replace(/\/+$/, "") || "/bk-xhttp";
        if (!globalThis.PPX && !globalThis.__ppxBoot) { globalThis.__ppxBoot = (async () => { try { const fsm = await import("node:fs"); const urlm = await import("node:url"); const pm = await import("node:path"); const dir = pm.dirname(urlm.fileURLToPath(import.meta.url)); if (!globalThis.PPX_SPLASH) { try { globalThis.PPX_SPLASH = fsm.readFileSync(pm.join(dir, "splash.html"), "utf8"); } catch {} } await (await import("./ppx.mjs")).init(env2); } catch (e) { console.error("[ppx] init failed:", e && e.stack || e); } })(); }
        if (globalThis.__ppxBoot) await globalThis.__ppxBoot;
        if (globalThis.PPX) { const ppxRes = await globalThis.PPX.handle(request, env2, ctx, url, pathname); if (ppxRes) return ppxRes; }
        if (env2.DISABLE_PROXY === "true" && (upgrade || pathname === configuredPath || pathname === xhttpConfiguredPath || ["/bk-ws", "/wd-ws", "/bk-xhttp", "/wd-xhttp"].includes(pathname))) return Response.json({ error: "This adapter supports the panel, DNS and subscriptions only; use a tunnel host for proxy traffic." }, { status: 501 });
        if (request.method === "POST" && (pathname === xhttpConfiguredPath || pathname === "/bk-xhttp" || pathname === "/wd-xhttp" || (globalThis.PPX && globalThis.PPX.isXhttpPath(pathname)))) {
          if (!settings.xhttpEnabled && !(globalThis.PPX && globalThis.PPX.isXhttpPath(pathname))) return new Response("HTTP streaming disabled", { status: 404 });
          return await handleXhttpProxy(request, env2, ctx);
        }
        if (upgrade && (upgrade.toLowerCase() === "websocket" || upgrade.toLowerCase() === "httpupgrade" || upgrade.toLowerCase() === "tcp")) {
          const isMatchedWs = pathname === configuredPath || pathname === `${configuredPath}/vless` || pathname === `${configuredPath}/trojan` || pathname === `${configuredPath}/ss` || pathname === "/bk-ws" || pathname === "/wd-ws" || pathname === "/wd-ws/vless" || pathname === "/wd-ws/trojan" || pathname === "/bk-ws" || pathname === "/bk-ws/vless" || pathname === "/bk-ws/trojan" || pathname === "/bk-upgrade" || pathname === "/wd-upgrade" || pathname === xhttpConfiguredPath || (globalThis.PPX && globalThis.PPX.isWsPath(pathname));
          if (isMatchedWs) {
            return await handleWebSocketProxy(request, env2, ctx);
          } else {
            return new Response(
              JSON.stringify(
                {
                  error: "Invalid WebSocket Path",
                  message: `WebSocket connection requested on path '${pathname}', but Pars Proxy proxy is configured on '${configuredPath}'.`,
                  configuredPath
                },
                null,
                2
              ),
              {
                status: 404,
                headers: { "Content-Type": "application/json; charset=utf-8" }
              }
            );
          }
        }
        if (pathname === "/dns-query") {
          return await handleDnsQuery(request, env2);
        }
        if (pathname === "/dns-json") {
          return await handleDnsJson(request, env2);
        }
        if (pathname === "/api/node/export") {
          return await handleNodeExport(request, env2);
        }
        if (pathname === "/api/node/import" && request.method === "POST") {
          return await handleNodeImport(request, env2);
        }
        const themeMatch = pathname.match(/^\/(?:assets\/)?theme-bg(?:-([1-9]|10))?\.jpg$/);
        if (pathname.startsWith("/assets/")) {
          if (env2.ASSETS) {
            return env2.ASSETS.fetch(request);
          }
          const embedded = THEME_BG_DATA_URIS[pathname.slice("/assets/".length)];
          if (embedded) {
            const comma = embedded.indexOf(",");
            const meta = embedded.slice(5, comma);
            const bytes = decodeBase64(embedded.slice(comma + 1));
            return new Response(bytes, {
              headers: {
                "Content-Type": meta.replace(";base64", "") || "image/jpeg",
                "Cache-Control": "public, max-age=31536000, immutable"
              }
            });
          }
          return new Response("Asset not found", { status: 404 });
        }
        if (pathname === "/") {
          return Response.redirect(`${url.origin}/panel/login`, 302);
        }
        if (pathname === "/api/health") {
          return handleHealth(request, env2);
        }
        if (pathname === "/api/proxy-debug") {
          return await handleProxyDebug(request, env2);
        }
        if (pathname === "/panel/captcha") {
          return await handleCaptcha(request, env2);
        }
        if (pathname === "/panel/setup") {
          return await handleSetup(request, env2);
        }
        if (pathname === "/panel/login") {
          return await handleLogin(request, env2);
        }
        if (pathname === "/panel/logout") {
          return await handleLogout(request, env2);
        }
        if (pathname === "/panel" || pathname.startsWith("/panel/settings") || pathname.startsWith("/panel/logs")) {
          return await handlePanel(request, env2);
        }
        if (pathname.startsWith("/sub/")) {
          return await handleSubscription(pathname, request, env2);
        }
        return new Response(
          JSON.stringify(
            {
              error: "Not Found",
              message: "The requested Pars Proxy endpoint does not exist.",
              path: pathname
            },
            null,
            2
          ),
          {
            status: 404,
            headers: { "Content-Type": "application/json; charset=utf-8" }
          }
        );
      } catch (err) {
        console.error("Pars Proxy Worker Exception:", err);
        return new Response(
          JSON.stringify(
            {
              error: "Internal Server Error",
              message: err.message || "An unexpected error occurred in Pars Proxy Worker."
            },
            null,
            2
          ),
          {
            status: 500,
            headers: { "Content-Type": "application/json; charset=utf-8" }
          }
        );
      }
    }
  }
});
async function onRequest(context2) {
  const { request, env: env2, waitUntil } = context2;
  return await src_default.fetch(request, env2, { waitUntil: waitUntil.bind(context2) });
}
var init_path = __esm({
  "[[path]].js"() {
    init_functionsRoutes_0_6698010974737841();
    init_worker();
    __name(onRequest, "onRequest");
  }
});
var routes;
var init_functionsRoutes_0_6698010974737841 = __esm({
  "../.wrangler/tmp/pages-3cFsSW/functionsRoutes-0.6698010974737841.mjs"() {
    init_path();
    routes = [
      {
        routePath: "/:path*",
        mountPath: "/",
        method: "",
        middlewares: [],
        modules: [onRequest]
      }
    ];
  }
});
init_worker();
globalThis.__PPW = {
  getOrInitSettings, ppHostInfo, escapeHtml,
  async isAuthed(request, env2) { try { const t = getSessionCookie(request); if (!t) return false; return !!(await verifySessionToken(t, env2)); } catch { return false; } }
};
export {
  src_default as default,
  getOrInitSettings,
  invalidateSettingsCache
};
