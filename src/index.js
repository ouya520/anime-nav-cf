const DEFAULT_ANIME_THEMES = [
  '"One Piece"',
  'Naruto',
  '"Crayon Shin-chan"',
  '"Demon Slayer"',
  '"Attack on Titan"',
  '"Jujutsu Kaisen"',
  '"Detective Conan"',
  'Doraemon',
  '"Spy x Family"',
  'Bleach',
  'Frieren',
  'Pokemon',
  '"Your Name"',
  '"Weathering With You"',
  '"Tokyo Ghoul"',
];

const CURRENT_SCHEMA_VERSION = 1;
const SCHEMA_MIGRATIONS = [];

let schemaReady = false;
let schemaPromise = null;
let refreshInFlight = null;
const advanceInFlight = { pc: null, mobile: null };
const WALLPAPER_TTL_MS = 3600 * 1000;
const WALLPAPER_HISTORY_LIMIT = 10;
const LOGIN_FAIL_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_MAX_FAILS = 8;
const loginFailures = new Map();

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};
const IMG_CSP = "default-src 'none'; sandbox";

function withSecHeaders(extra = {}) {
  return { ...SEC_HEADERS, ...extra };
}

function matchEtag(headerVal, etag) {
  if (!headerVal || !etag) return false;
  const norm = (v) => String(v).trim().replace(/^W\//i, '');
  const target = norm(etag);
  return String(headerVal).split(',').some((part) => norm(part) === target);
}

function safeInt(val, fallback) {
  const n = Number(val);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function sanitizeIconSrc(raw) {
  const s = String(raw || '').trim().slice(0, 1000);
  if (!s) return '';
  if (s.startsWith('/api/favicon?') || /^https?:\/\//i.test(s) || /^data:image\//i.test(s)) return s;
  return '';
}

async function readBodyWithLimit(stream, maxBytes) {
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || !value.byteLength) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch (_) {}
        return null;
      }
      chunks.push(value);
    }
  } catch (_) {
    try { await reader.cancel(); } catch (_) {}
    return null;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

async function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(String(a))),
    crypto.subtle.digest('SHA-256', enc.encode(String(b))),
  ]);
  const ua = new Uint8Array(ha);
  const ub = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: withSecHeaders({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    }),
  });
}

function ok(data = null) {
  return json({ code: 0, msg: 'ok', data });
}

function fail(msg, code = 1, status = 200) {
  return json({ code, msg, data: null }, status);
}

function getClientIp(request) {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Real-IP') || 'unknown';
}

function checkLoginRateLimit(ip) {
  const now = Date.now();
  const rec = loginFailures.get(ip);
  if (!rec) return false;
  if (now - rec.firstAt > LOGIN_FAIL_WINDOW_MS) {
    loginFailures.delete(ip);
    return false;
  }
  return rec.count >= LOGIN_MAX_FAILS;
}

function recordLoginFailure(ip) {
  const now = Date.now();
  if (loginFailures.size > 500) {
    for (const [k, v] of loginFailures) {
      if (now - v.firstAt > LOGIN_FAIL_WINDOW_MS) loginFailures.delete(k);
    }
    while (loginFailures.size >= 2000) {
      const oldest = loginFailures.keys().next().value;
      if (oldest === undefined) break;
      loginFailures.delete(oldest);
    }
  }
  const rec = loginFailures.get(ip);
  if (!rec || now - rec.firstAt > LOGIN_FAIL_WINDOW_MS) {
    loginFailures.set(ip, { count: 1, firstAt: now });
  } else {
    rec.count += 1;
  }
}

function clearLoginFailure(ip) {
  loginFailures.delete(ip);
}

async function ensureSchema(env) {
  if (schemaReady || !env.DB) return;
  if (schemaPromise) return schemaPromise;
  schemaPromise = (async () => {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS groups (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL UNIQUE,
      icon TEXT DEFAULT 'material-symbols:folder-outline',
      sort INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      group_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      url TEXT NOT NULL,
      icon_type INTEGER NOT NULL DEFAULT 3,
      icon_src TEXT DEFAULT '',
      icon_text TEXT DEFAULT '',
      icon_bg TEXT DEFAULT '#2b5aed',
      open_method INTEGER NOT NULL DEFAULT 2,
      sort INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
    )`),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_items_group ON items(group_id, sort)'),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    )`),
  ]);

  const verRow = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind('schema_version').first();
  let curVer = verRow ? Number(verRow.value || 0) : 0;
  const now = Date.now();
  if (!curVer) {
    await env.DB.prepare(
      'INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)'
    ).bind('schema_version', String(CURRENT_SCHEMA_VERSION), now).run();
    curVer = CURRENT_SCHEMA_VERSION;
  }
  for (const mig of SCHEMA_MIGRATIONS) {
    if (mig.version > curVer) {
      for (const sql of mig.statements) {
        try { await env.DB.prepare(sql).run(); } catch (_) {}
      }
      await env.DB.prepare(
        'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at'
      ).bind('schema_version', String(mig.version), Date.now()).run();
      curVer = mig.version;
    }
  }
  schemaReady = true;
  })().finally(() => {
    schemaPromise = null;
  });
  return schemaPromise;
}

function b64urlEncode(bytes) {
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function b64urlDecode(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getSetting(env, key) {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  return row ? row.value : '';
}

async function getSettingsBatch(env, keys) {
  if (!keys.length) return {};
  const placeholders = keys.map(() => '?').join(',');
  const { results } = await env.DB.prepare(
    `SELECT key, value, updated_at FROM settings WHERE key IN (${placeholders})`
  ).bind(...keys).all();
  const map = {};
  for (const r of (results || [])) {
    map[r.key] = { value: r.value, updated_at: r.updated_at };
  }
  return map;
}

function parseJsonArr(raw) {
  if (!raw) return [];
  try {
    const a = JSON.parse(raw);
    return Array.isArray(a) ? a : [];
  } catch (_) {
    return [];
  }
}

function parseJsonObj(raw) {
  if (!raw) return {};
  try {
    const o = JSON.parse(raw);
    return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
  } catch (_) {
    return {};
  }
}

function normalizeHistEntry(item) {
  if (!item) return null;
  if (typeof item === 'string') return { url: item, theme: '' };
  if (typeof item === 'object' && item.url) return { url: String(item.url), theme: String(item.theme || '') };
  return null;
}

function upsertStmt(env, key, value, now = Date.now()) {
  return env.DB.prepare(
    'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at'
  ).bind(key, String(value), now);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, baseKey, 256);
  return `pbkdf2$${b64urlEncode(salt)}$${b64urlEncode(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith('pbkdf2$')) return false;
  const parts = stored.split('$');
  if (parts.length !== 3) return false;
  try {
    const salt = b64urlDecode(parts[1]);
    const expected = b64urlDecode(parts[2]);
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, baseKey, 256);
    const actual = new Uint8Array(bits);
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
    return diff === 0;
  } catch (_) {
    return false;
  }
}

async function isInitialized(env) {
  if (env.ADMIN_PASSWORD) return true;
  const savedPass = await getSetting(env, 'admin_pass');
  return Boolean(savedPass);
}

async function getSigningSecret(env) {
  if (env.JWT_SECRET) return env.JWT_SECRET;
  if (env.ADMIN_PASSWORD) {
    const enc = new TextEncoder();
    const hash = await crypto.subtle.digest('SHA-256', enc.encode(`${env.ADMIN_PASSWORD}:anime-nav-cf-jwt-v1`));
    return b64urlEncode(new Uint8Array(hash));
  }
  return getSetting(env, 'jwt_secret');
}

async function signToken(payload, secret) {
  const enc = new TextEncoder();
  const body = b64urlEncode(enc.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(body));
  return `${body}.${b64urlEncode(new Uint8Array(sigBuf))}`;
}

async function verifyToken(token, secret) {
  if (!token || !secret || !token.includes('.')) return null;
  try {
    const parts = token.split('.');
    if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
    const [body, sig] = parts;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('HMAC', key, b64urlDecode(sig), enc.encode(body));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
    if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') return null;
    if (Date.now() > payload.exp) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

async function requireAuth(request, env) {
  const token = request.headers.get('token') || '';
  const secret = await getSigningSecret(env);
  if (!secret) return null;
  return verifyToken(token, secret);
}

function formatItem(row) {
  return {
    id: row.id,
    itemIconGroupId: row.group_id,
    title: row.title,
    url: row.url,
    openMethod: row.open_method,
    sort: row.sort,
    icon: {
      itemType: row.icon_type,
      src: row.icon_src || '',
      text: row.icon_text || '',
      backgroundColor: row.icon_bg || '',
    },
  };
}

function isValidPublicDomain(domain) {
  if (!domain || domain.length > 253) return false;
  const d = domain.toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(d)) return false;
  if (d === 'localhost' || d.endsWith('.localhost') || d.endsWith('.local') || d.endsWith('.internal') || d.endsWith('.lan') || d.endsWith('.arpa') || d.endsWith('.home')) return false;
  return true;
}

function isValidPublicHttpUrl(rawUrl) {
  if (!/^https?:\/\//i.test(rawUrl)) return false;
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return false;
    if (u.port && u.port !== '80' && u.port !== '443') return false;
    return isValidPublicDomain(u.hostname);
  } catch (_) {
    return false;
  }
}

function isTinyPng(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (bytes.length < 24) return false;
  if (bytes[0] !== 0x89 || bytes[1] !== 0x50 || bytes[2] !== 0x4e || bytes[3] !== 0x47) return false;
  const width = ((bytes[16] << 24) | (bytes[17] << 16) | (bytes[18] << 8) | bytes[19]) >>> 0;
  const height = ((bytes[20] << 24) | (bytes[21] << 16) | (bytes[22] << 8) | bytes[23]) >>> 0;
  return width <= 16 && height <= 16;
}

async function handleFaviconProxy(request, url, ctx) {
  const rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  if (!isValidPublicDomain(rawDomain)) {
    return new Response('Invalid domain', { status: 400, headers: SEC_HEADERS });
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://favicon-cache.internal/${rawDomain}`, { method: 'GET' });
  const cached = await cache.match(cacheKey);
  if (cached) return cached;

  const sources = [
    { url: `https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(rawDomain)}`, skipTinyPng: true },
    { url: `https://icons.duckduckgo.com/ip3/${encodeURIComponent(rawDomain)}.ico`, skipTinyPng: false },
    { url: `https://${rawDomain}/favicon.ico`, skipTinyPng: false },
  ];

  for (const src of sources) {
    try {
      const res = await fetch(src.url, {
        headers: { 'User-Agent': BROWSER_UA },
        redirect: 'follow',
        signal: AbortSignal.timeout(4000),
      });
      if (!res.ok) continue;
      if (res.url && !isValidPublicHttpUrl(res.url)) continue;
      const ctype = (res.headers.get('Content-Type') || '').toLowerCase();
      if (ctype && !ctype.includes('image') && !ctype.includes('icon') && !ctype.includes('octet-stream')) continue;
      const contentLen = Number(res.headers.get('Content-Length') || 0);
      if (contentLen > 1024 * 1024) continue;
      const buf = await readBodyWithLimit(res.body, 1024 * 1024);
      if (!buf || buf.byteLength < 64) continue;
      if (src.skipTinyPng && isTinyPng(buf)) continue;

      const out = new Response(buf, {
        status: 200,
        headers: withSecHeaders({
          'Content-Type': ctype && ctype.includes('image') ? ctype : 'image/x-icon',
          'Content-Security-Policy': IMG_CSP,
          'Cache-Control': 'public, max-age=604800',
        }),
      });
      ctx.waitUntil(cache.put(cacheKey, out.clone()));
      return out;
    } catch (_) {}
  }

  const notFound = new Response('Favicon not found', {
    status: 404,
    headers: withSecHeaders({ 'Cache-Control': 'public, max-age=3600' }),
  });
  ctx.waitUntil(cache.put(cacheKey, notFound.clone()));
  return notFound;
}

function parseThemesList(raw) {
  if (!raw || !raw.trim()) return DEFAULT_ANIME_THEMES;
  const list = raw.split(/[\n,，]+/).map((s) => s.trim()).filter(Boolean).slice(0, 30);
  return list.length ? list : DEFAULT_ANIME_THEMES;
}

function shuffleArr(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function pickWeightedTheme(themes, weights) {
  const entries = themes.map((t) => ({
    theme: t,
    w: Math.max(1, Math.min(50, Number((weights && weights[t]) ?? 10))),
  }));
  const total = entries.reduce((sum, e) => sum + e.w, 0);
  let r = Math.random() * total;
  for (const e of entries) {
    r -= e.w;
    if (r <= 0) return e.theme;
  }
  return entries[0].theme;
}

const WP_KIND_CFG = {
  pc: {
    urlKey: 'bg_pc',
    themeKey: 'bg_pc_theme',
    histKey: 'bg_pc_history',
    queueKey: 'wp_queue_pc',
    favKey: 'wp_favorites_pc',
    seenKey: 'wp_seen_pc',
    stepKey: 'wp_step_pc',
    refillKey: 'wp_refill_until_pc',
    customKey: 'wp_custom_pc',
    atleast: '1920x1080',
    ratios: '16x9,16x10',
    minAspect: 1.45,
    maxAspect: 2.15,
    tiers: [
      { minMp: 8.0, minKbps: 160, minSize: 0, maxSize: 5 * 1024 * 1024 },
      { minMp: 8.0, minKbps: 160, minSize: 5 * 1024 * 1024, maxSize: 8 * 1024 * 1024 },
      { minMp: 3.5, minKbps: 220, minSize: 0, maxSize: 5 * 1024 * 1024 },
      { minMp: 3.5, minKbps: 220, minSize: 5 * 1024 * 1024, maxSize: 8 * 1024 * 1024 },
      { minMp: 2.0, minKbps: 260, minSize: 0, maxSize: 5 * 1024 * 1024 },
    ],
  },
  mobile: {
    urlKey: 'bg_mobile',
    themeKey: 'bg_mobile_theme',
    histKey: 'bg_mobile_history',
    queueKey: 'wp_queue_mobile',
    favKey: 'wp_favorites_mobile',
    seenKey: 'wp_seen_mobile',
    stepKey: 'wp_step_mobile',
    refillKey: 'wp_refill_until_mobile',
    customKey: 'wp_custom_mobile',
    atleast: '1080x1920',
    ratios: '9x16,9x18,10x16',
    minAspect: 0.42,
    maxAspect: 0.68,
    tiers: [
      { minMp: 3.5, minKbps: 180, minSize: 0, maxSize: 2560 * 1024 },
      { minMp: 3.5, minKbps: 180, minSize: 2560 * 1024, maxSize: 4608 * 1024 },
      { minMp: 2.0, minKbps: 240, minSize: 0, maxSize: 2560 * 1024 },
    ],
  },
};

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const WP_QUEUE_MAX = 25;
const WP_QUEUE_REFILL_THRESHOLD = 3;
const WP_UPSTREAM_TIMEOUT_MS = 5000;
const WP_REFILL_BUDGET_MS = 9000;
const WP_PREWARM_TIMEOUT_MS = 8000;
const WP_WH_429_COOLDOWN_MS = 15 * 60 * 1000;
const WP_SHORT_COOLDOWN_MS = 2 * 60 * 1000;
const WP_CF_MAX_CACHE_BYTES = 12 * 1024 * 1024;
const MOEBOORU_BLACKLIST = new Set([
  'bikini', 'swimsuit', 'swimsuits', 'underwear', 'lingerie', 'cleavage', 'panties',
  'bra', 'nude', 'naked', 'ecchi', 'see_through', 'wet_clothes', 'uncensored',
  'comic', '4koma', 'scan', 'magazine_scan', 'monochrome', 'sketch', 'text',
  'watermark', 'character_sheet', 'reference_sheet', 'calendar', 'pixel_art',
  'cropped', 'unfinished', 'cover', 'magazine', 'poster', 'logo', 'doujin_cover',
  'white_background', 'simple_background', 'transparent_background',
]);

function isAllowedWallpaperHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (!h) return false;
  if (h === 'w.wallhaven.cc' || h === 'th.wallhaven.cc' || h === 'wallhaven.cc') return true;
  if (h === 'konachan.net' || h.endsWith('.konachan.net')) return true;
  if (h === 'konachan.com' || h.endsWith('.konachan.com')) return true;
  if (h === 'yande.re' || h.endsWith('.yande.re')) return true;
  return false;
}

function getWallpaperSourceKind(targetUrl) {
  try {
    const h = new URL(targetUrl).hostname.toLowerCase();
    if (h === 'wallhaven.cc' || h.endsWith('.wallhaven.cc')) return 'wh';
    if (h === 'konachan.net' || h.endsWith('.konachan.net') || h === 'konachan.com' || h.endsWith('.konachan.com')) return 'kn';
    if (h === 'yande.re' || h.endsWith('.yande.re')) return 'yn';
  } catch (_) {}
  return 'other';
}

function getDynamicReferer(targetUrl) {
  const kind = getWallpaperSourceKind(targetUrl);
  if (kind === 'kn') return 'https://konachan.net/';
  if (kind === 'yn') return 'https://yande.re/';
  if (kind === 'wh') return 'https://wallhaven.cc/';
  return '';
}

function normalizeWallpaperUrl(raw) {
  let u = String(raw || '').trim();
  if (!u) return '';
  if (u.startsWith('//')) u = 'https:' + u;
  else if (u.startsWith('http://')) u = 'https://' + u.slice(7);
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== 'https:') return '';
    return parsed.href.replace(/'/g, '%27').replace(/"/g, '%22');
  } catch (_) {
    return '';
  }
}

const WP_SEEN_HOT_LIMIT = 30;
const WP_SEEN_FPS_LIMIT = 600;
const WP_WH_TOPRANGES = ['1M', '3M', '6M', '1y'];

function wallpaperDedupKey(rawUrl, md5Hint = '') {
  const hint = String(md5Hint || '').trim().toLowerCase();
  if (/^[a-f0-9]{32}$/.test(hint)) return 'md5:' + hint;
  const u = normalizeWallpaperUrl(rawUrl) || String(rawUrl || '').trim();
  if (!u) return '';
  const whM = u.match(/wallhaven-([a-z0-9]+)\./i);
  if (whM) return 'wh:' + whM[1].toLowerCase();
  const md5M = u.match(/(?:^|[\/%_\s-])([a-f0-9]{32})(?:$|[\/%_\s.-])/i);
  if (md5M) return 'md5:' + md5M[1].toLowerCase();
  return u;
}

function makeDedupSet(items) {
  const s = new Set();
  for (const item of (items || [])) {
    const u = typeof item === 'string' ? item : (item && item.url ? item.url : '');
    if (!u) continue;
    s.add(u);
    const k = wallpaperDedupKey(u);
    if (k) s.add(k);
  }
  return s;
}

function hasInDedupSet(set, url, md5Hint = '') {
  if (!set || !set.size) return false;
  if (url && set.has(url)) return true;
  const k = wallpaperDedupKey(url, md5Hint);
  return Boolean(k && set.has(k));
}

function pushSeenHot(seenArr, url) {
  if (!url) return seenArr.slice(0, WP_SEEN_HOT_LIMIT);
  return [url, ...seenArr.filter((u) => u && u !== url)].slice(0, WP_SEEN_HOT_LIMIT);
}

function pushSeenFps(fpsArr, url, md5Hint = '') {
  const k = wallpaperDedupKey(url, md5Hint);
  if (!k) return fpsArr.slice(0, WP_SEEN_FPS_LIMIT);
  return [k, ...fpsArr.filter((x) => x && x !== k)].slice(0, WP_SEEN_FPS_LIMIT);
}

function selectBucketedBatch(items, cfg, themeLabel, seenSet, blacklistSet, maxPick = 7) {
  const picked = [];
  const used = new Set();

  for (const tier of cfg.tiers) {
    if (picked.length >= maxPick) break;
    const bucket = [];
    for (const it of items) {
      if (!it || !it.path) continue;
      const dk = wallpaperDedupKey(it.path, it.md5);
      if (used.has(it.path) || (dk && used.has(dk))) continue;
      if (hasInDedupSet(blacklistSet, it.path, it.md5)) continue;
      if (hasInDedupSet(seenSet, it.path, it.md5)) continue;
      const w = Number(it.dimension_x || 0);
      const h = Number(it.dimension_y || 0);
      const size = Number(it.file_size || 0);
      if (!w || !h || !size) continue;
      const aspect = w / h;
      if (aspect < cfg.minAspect || aspect > cfg.maxAspect) continue;
      const mp = (w * h) / 1000000;
      if (mp < tier.minMp) continue;
      if (size < tier.minSize || size > tier.maxSize) continue;
      const isPng = (it.file_type || '').toLowerCase() === 'image/png';
      if (!isPng && size / mp < tier.minKbps * 1024) continue;
      bucket.push(it);
    }
    if (!bucket.length) continue;
    bucket.sort((a, b) => (b.favorites || 0) - (a.favorites || 0));
    const cut = Math.max(1, Math.ceil(bucket.length * 0.6));
    const pool = [...shuffleArr(bucket.slice(0, cut)), ...shuffleArr(bucket.slice(cut))];
    for (const it of pool) {
      if (picked.length >= maxPick) break;
      const dk = wallpaperDedupKey(it.path, it.md5);
      used.add(it.path);
      if (dk) used.add(dk);
      picked.push({ url: it.path, theme: themeLabel || '' });
    }
  }
  return picked;
}

async function fetchWallhavenTiered(cfg, kindKey, categories, themes, weights, hasCustomThemes, cursors, seenSet, blacklistSet, deadline) {
  const cKey = `${kindKey}_wh`;
  const curPage = Math.max(1, Number(cursors[cKey] || 1));
  const useGeneralOnly = kindKey === 'mobile' && !hasCustomThemes;
  const randTheme = useGeneralOnly ? null : pickWeightedTheme(themes, weights);
  const r = Math.random();
  const sortMode = r < 0.35 ? 'toplist' : (r < 0.80 ? 'favorites' : 'random');
  const tryThemes = useGeneralOnly ? [null] : [randTheme, null];
  let lastWarning = '';
  let hitRateLimit = false;
  let transientFail = false;

  for (const theme of tryThemes) {
    const rem = deadline - Date.now();
    if (rem < 2000) break;
    // Only use random sorting on general pool (no narrow single-theme query) with fixed page=1
    const effSort = (sortMode === 'random' && !theme) ? 'random' : (sortMode === 'random' ? 'favorites' : sortMode);
    const maxCap = theme ? 6 : 15;
    const reqPage = effSort === 'random' ? 1 : (((curPage - 1) % maxCap) + 1);
    const q = new URLSearchParams({
      categories,
      purity: '100',
      atleast: cfg.atleast,
      ratios: cfg.ratios,
      sorting: effSort,
      order: 'desc',
      page: String(reqPage),
    });
    if (effSort === 'toplist') {
      q.set('topRange', WP_WH_TOPRANGES[Math.floor(Math.random() * WP_WH_TOPRANGES.length)]);
    }
    if (theme) q.set('q', theme);

    try {
      const res = await fetch(`https://wallhaven.cc/api/v1/search?${q.toString()}`, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(Math.min(WP_UPSTREAM_TIMEOUT_MS, rem)),
      });
      if (res.status === 429 || res.status === 403) {
        hitRateLimit = true;
        lastWarning = `Wallhaven HTTP ${res.status}`;
        break;
      }
      if (!res.ok) {
        transientFail = true;
        lastWarning = `Wallhaven HTTP ${res.status}`;
        continue;
      }
      const ctype = (res.headers.get('content-type') || '').toLowerCase();
      if (!ctype.includes('application/json')) {
        transientFail = true;
        lastWarning = 'Wallhaven 返回非 JSON 响应';
        break;
      }
      const body = await res.json().catch(() => null);
      const items = body && Array.isArray(body.data) ? body.data : null;
      if (!items) {
        transientFail = true;
        lastWarning = 'Wallhaven JSON 异常';
        break;
      }
      const lastPage = Math.max(1, Math.min(maxCap, Number(body && body.meta && body.meta.last_page) || maxCap));
      if (effSort !== 'random') {
        cursors[cKey] = reqPage >= lastPage ? 1 : (reqPage + 1);
      }
      if (!items.length) {
        if (effSort !== 'random') cursors[cKey] = 1;
        lastWarning = 'Wallhaven 返回空页';
        continue;
      }
      const normalized = items.map((it) => {
        const normUrl = normalizeWallpaperUrl(it && it.path);
        return normUrl ? { ...it, path: normUrl } : null;
      }).filter(Boolean);
      const batch = selectBucketedBatch(normalized, cfg, theme || '', seenSet, blacklistSet, 7);
      if (batch.length) {
        return { batch, warning: '', rateLimited: false, transientFail: false };
      }
      lastWarning = '本页未匹配未看高清壁纸';
    } catch (err) {
      transientFail = true;
      lastWarning = err && err.name === 'TimeoutError' ? 'Wallhaven 请求超时' : 'Wallhaven 网络异常';
      break;
    }
  }
  return { batch: [], warning: lastWarning, rateLimited: hitRateLimit, transientFail };
}

async function fetchMoebooruTiered(baseUrl, sourceName, srcCode, cfg, kindKey, categories, cursors, seenSet, blacklistSet, deadline) {
  const cKey = `${kindKey}_${srcCode}`;
  const useNewest = Math.random() < 0.25;
  const baseTags = kindKey === 'mobile'
    ? 'rating:safe height:>=1920 width:<=2500'
    : (categories === '100' ? 'rating:safe scenery width:>=1920' : 'rating:safe width:>=1920');
  const tags = useNewest ? `${baseTags} score:>=20` : `${baseTags} order:score`;
  const maxPage = kindKey === 'mobile' ? 15 : 30;
  const curPage = Math.max(1, Number(cursors[cKey] || 1));
  const firstPage = ((curPage - 1) % maxPage) + 1;
  let secondPage = 1 + Math.floor(Math.random() * maxPage);
  if (secondPage === firstPage) secondPage = (firstPage % maxPage) + 1;
  const pagesToTry = [firstPage, secondPage];
  let lastWarning = '';

  for (let idx = 0; idx < pagesToTry.length; idx++) {
    const rem = deadline - Date.now();
    if (rem < 2000) break;
    const page = pagesToTry[idx];
    const reqUrl = `${baseUrl}/post.json?limit=100&page=${page}&tags=${encodeURIComponent(tags)}`;
    try {
      const res = await fetch(reqUrl, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(Math.min(WP_UPSTREAM_TIMEOUT_MS, rem)),
      });
      if (!res.ok) {
        return { batch: [], failed: true, warning: `${sourceName} HTTP ${res.status}` };
      }
      const ctype = (res.headers.get('content-type') || '').toLowerCase();
      if (!ctype.includes('application/json')) {
        return { batch: [], failed: true, warning: `${sourceName} 返回非 JSON 响应` };
      }
      const data = await res.json().catch(() => null);
      if (!Array.isArray(data)) {
        return { batch: [], failed: true, warning: `${sourceName} 数据格式异常` };
      }
      cursors[cKey] = (!data.length || page >= maxPage) ? 1 : (page + 1);
      if (!data.length) {
        lastWarning = `${sourceName} 返回空页`;
        continue;
      }
      const mapped = [];
      for (const post of data) {
        if (!post || post.status !== 'active' || post.rating !== 's') continue;
        if (Number(post.score || 0) < (useNewest ? 20 : 15)) continue;
        const tagTokens = String(post.tags || '').toLowerCase().split(/\s+/).filter(Boolean);
        let blocked = false;
        for (const t of tagTokens) {
          if (MOEBOORU_BLACKLIST.has(t)) { blocked = true; break; }
        }
        if (blocked) continue;
        const maxLosslessBytes = kindKey === 'mobile' ? 3 * 1024 * 1024 : 5 * 1024 * 1024;
        const rawFileUrl = normalizeWallpaperUrl(post.file_url);
        const rawFileSize = Number(post.file_size || 0);
        const useLossless = Boolean(rawFileUrl && rawFileSize > 0 && rawFileSize <= maxLosslessBytes);
        const chosenUrl = useLossless ? rawFileUrl : normalizeWallpaperUrl(post.jpeg_url || post.file_url);
        if (!chosenUrl) continue;
        let hostOk = false;
        try { hostOk = isAllowedWallpaperHost(new URL(chosenUrl).hostname); } catch (_) {}
        if (!hostOk) continue;
        const size = useLossless
          ? rawFileSize
          : (Number(post.jpeg_file_size) > 0 ? Number(post.jpeg_file_size) : rawFileSize);
        const w = useLossless ? Number(post.width || 0) : Number(post.jpeg_width || post.width || 0);
        const h = useLossless ? Number(post.height || 0) : Number(post.jpeg_height || post.height || 0);
        if (!w || !h || !size) continue;
        const fileType = /\.png(\?|$)/i.test(chosenUrl) ? 'image/png' : 'image/jpeg';
        mapped.push({
          path: chosenUrl,
          md5: String(post.md5 || ''),
          dimension_x: w,
          dimension_y: h,
          file_size: size,
          file_type: fileType,
          favorites: Number(post.score || 0),
        });
      }
      const batch = selectBucketedBatch(mapped, cfg, '', seenSet, blacklistSet, 12);
      if (batch.length) {
        return { batch, failed: false, warning: '' };
      }
      lastWarning = `${sourceName} 本页未匹配未看高清壁纸`;
    } catch (err) {
      return {
        batch: [],
        failed: true,
        warning: err && err.name === 'TimeoutError' ? `${sourceName} 请求超时` : `${sourceName} 网络异常`,
      };
    }
  }
  return { batch: [], failed: false, warning: lastWarning };
}

async function refillQueue(env, kindKey, force = false) {
  const cfg = WP_KIND_CFG[kindKey];
  const seenFpsKey = `wp_seen_fps_${kindKey}`;
  const now = Date.now();
  const batchMap = await getSettingsBatch(env, [
    'wp_wh_cooldown_until',
    'wp_kn_cooldown_until',
    'wp_yn_cooldown_until',
    cfg.refillKey,
    cfg.urlKey,
    'wp_themes',
    'wp_categories',
    'wp_theme_weights',
    'wp_blacklist',
    'wp_page_cursors',
    cfg.seenKey,
    seenFpsKey,
    cfg.favKey,
    cfg.queueKey,
  ]);

  const curUrl = batchMap[cfg.urlKey]?.value || '';
  const existingQueue = parseJsonArr(batchMap[cfg.queueKey]?.value);
  const whUntil = Number(batchMap.wp_wh_cooldown_until?.value || 0);
  const knUntil = Number(batchMap.wp_kn_cooldown_until?.value || 0);
  const ynUntil = Number(batchMap.wp_yn_cooldown_until?.value || 0);

  if (now < whUntil && now < knUntil && now < ynUntil) {
    return { queue: existingQueue, warning: '图源均在冷却中，已切换历史缓存图', allCooldown: true };
  }
  if (!force) {
    const refillUntil = Number(batchMap[cfg.refillKey]?.value || 0);
    if (now < refillUntil) {
      return { queue: existingQueue, warning: '', allCooldown: false };
    }
  }

  await env.DB.batch([upsertStmt(env, cfg.refillKey, String(now + 30000), now)]);

  const rawThemes = String(batchMap.wp_themes?.value || '').trim();
  const hasCustomThemes = Boolean(rawThemes);
  const themes = parseThemesList(rawThemes);
  const rawCats = batchMap.wp_categories?.value || '010';
  const categories = ['010', '100', '110', '111'].includes(rawCats) ? rawCats : '010';
  const weights = parseJsonObj(batchMap.wp_theme_weights?.value);
  const cursors = parseJsonObj(batchMap.wp_page_cursors?.value);
  const blacklist = parseJsonArr(batchMap.wp_blacklist?.value);
  const seenArr = parseJsonArr(batchMap[cfg.seenKey]?.value);
  const seenFpsArr = parseJsonArr(batchMap[seenFpsKey]?.value);
  const favsArr = parseJsonArr(batchMap[cfg.favKey]?.value);
  const blacklistSet = makeDedupSet(blacklist);
  const seenSet = makeDedupSet([curUrl, ...seenArr, ...seenFpsArr, ...favsArr, ...existingQueue]);

  // 3-source round-robin with orientation routing
  const baseOrder = (kindKey === 'mobile' && !hasCustomThemes) ? ['kn', 'yn', 'wh'] : ['wh', 'kn', 'yn'];
  const rotKey = `${kindKey}_src_idx`;
  const rotIdx = Number(cursors[rotKey] || 0) % baseOrder.length;
  const order = [...baseOrder.slice(rotIdx), ...baseOrder.slice(0, rotIdx)];
  cursors[rotKey] = (rotIdx + 1) % baseOrder.length;

  const deadline = now + WP_REFILL_BUDGET_MS;
  const cooldownStmts = [];
  let batch = [];
  let lastWarning = '';

  for (const src of order) {
    if (batch.length || deadline - Date.now() < 2000) break;
    if (src === 'wh' && now >= whUntil) {
      const whRes = await fetchWallhavenTiered(cfg, kindKey, categories, themes, weights, hasCustomThemes, cursors, seenSet, blacklistSet, deadline);
      const t = Date.now();
      if (whRes.batch.length) {
        batch = whRes.batch;
        lastWarning = '';
      } else {
        lastWarning = whRes.warning || lastWarning;
        if (whRes.rateLimited) cooldownStmts.push(upsertStmt(env, 'wp_wh_cooldown_until', String(t + WP_WH_429_COOLDOWN_MS), t));
        else if (whRes.transientFail) cooldownStmts.push(upsertStmt(env, 'wp_wh_cooldown_until', String(t + WP_SHORT_COOLDOWN_MS), t));
      }
    } else if (src === 'kn' && now >= knUntil) {
      const knRes = await fetchMoebooruTiered('https://konachan.net', 'Konachan', 'kn', cfg, kindKey, categories, cursors, seenSet, blacklistSet, deadline);
      const t = Date.now();
      if (knRes.batch.length) {
        batch = knRes.batch;
        lastWarning = '';
      } else {
        lastWarning = knRes.warning || lastWarning;
        if (knRes.failed) cooldownStmts.push(upsertStmt(env, 'wp_kn_cooldown_until', String(t + WP_SHORT_COOLDOWN_MS), t));
      }
    } else if (src === 'yn' && now >= ynUntil) {
      const ynRes = await fetchMoebooruTiered('https://yande.re', 'Yande.re', 'yn', cfg, kindKey, categories, cursors, seenSet, blacklistSet, deadline);
      const t = Date.now();
      if (ynRes.batch.length) {
        batch = ynRes.batch;
        lastWarning = '';
      } else {
        lastWarning = ynRes.warning || lastWarning;
        if (ynRes.failed) cooldownStmts.push(upsertStmt(env, 'wp_yn_cooldown_until', String(t + WP_SHORT_COOLDOWN_MS), t));
      }
    }
  }

  const endNow = Date.now();
  cooldownStmts.push(upsertStmt(env, 'wp_page_cursors', JSON.stringify(cursors), endNow));
  if (!batch.length) {
    cooldownStmts.push(upsertStmt(env, cfg.refillKey, '0', endNow));
    await env.DB.batch(cooldownStmts);
    return { queue: existingQueue, warning: lastWarning, allCooldown: false };
  }

  // Re-read latest state before write to prevent 3-9s race overwrite & preserve queue[0] prewarm
  const freshMap = await getSettingsBatch(env, [cfg.urlKey, cfg.queueKey, cfg.seenKey, seenFpsKey, cfg.favKey, 'wp_blacklist']);
  const latestCur = freshMap[cfg.urlKey]?.value || '';
  const latestQueueRaw = parseJsonArr(freshMap[cfg.queueKey]?.value);
  const latestBlSet = makeDedupSet(parseJsonArr(freshMap.wp_blacklist?.value));
  const latestSeenSet = makeDedupSet([
    latestCur,
    ...parseJsonArr(freshMap[cfg.seenKey]?.value),
    ...parseJsonArr(freshMap[seenFpsKey]?.value),
    ...parseJsonArr(freshMap[cfg.favKey]?.value),
  ]);

  const keptQueue = [];
  const inQueueSet = new Set();
  for (const item of latestQueueRaw) {
    if (!item || !item.url) continue;
    if (hasInDedupSet(latestBlSet, item.url) || hasInDedupSet(latestSeenSet, item.url) || hasInDedupSet(inQueueSet, item.url)) continue;
    inQueueSet.add(item.url);
    const dk = wallpaperDedupKey(item.url);
    if (dk) inQueueSet.add(dk);
    keptQueue.push({ url: item.url, theme: item.theme || '' });
  }

  const freshUnique = [];
  for (const item of batch) {
    if (!item || !item.url) continue;
    if (hasInDedupSet(latestBlSet, item.url) || hasInDedupSet(latestSeenSet, item.url) || hasInDedupSet(inQueueSet, item.url)) continue;
    inQueueSet.add(item.url);
    const dk = wallpaperDedupKey(item.url);
    if (dk) inQueueSet.add(dk);
    freshUnique.push({ url: item.url, theme: item.theme || '' });
  }

  const merged = [...keptQueue, ...shuffleArr(freshUnique)].slice(0, WP_QUEUE_MAX);
  cooldownStmts.push(upsertStmt(env, cfg.queueKey, JSON.stringify(merged), endNow));
  await env.DB.batch(cooldownStmts);
  return { queue: merged, warning: '', allCooldown: false };
}

function isUrlInCooldown(targetUrl, cooldownMap, now) {
  const src = getWallpaperSourceKind(targetUrl);
  if (src === 'wh') return now < Number(cooldownMap.wp_wh_cooldown_until?.value || 0);
  if (src === 'kn') return now < Number(cooldownMap.wp_kn_cooldown_until?.value || 0);
  if (src === 'yn') return now < Number(cooldownMap.wp_yn_cooldown_until?.value || 0);
  return false;
}

async function advanceWallpaperKind(env, kindKey, ctx, skipSource = '') {
  if (advanceInFlight[kindKey]) return advanceInFlight[kindKey];
  advanceInFlight[kindKey] = _advanceWallpaperKindImpl(env, kindKey, ctx, skipSource).finally(() => {
    advanceInFlight[kindKey] = null;
  });
  return advanceInFlight[kindKey];
}

async function _advanceWallpaperKindImpl(env, kindKey, ctx, skipSource = '') {
  const cfg = WP_KIND_CFG[kindKey];
  const seenFpsKey = `wp_seen_fps_${kindKey}`;
  const favIdxKey = `wp_fav_idx_${kindKey}`;
  const map = await getSettingsBatch(env, [
    cfg.urlKey,
    cfg.themeKey,
    cfg.histKey,
    cfg.queueKey,
    cfg.favKey,
    cfg.seenKey,
    seenFpsKey,
    favIdxKey,
    cfg.stepKey,
    'wp_blacklist',
    'wp_wh_cooldown_until',
    'wp_kn_cooldown_until',
    'wp_yn_cooldown_until',
  ]);

  const curUrl = map[cfg.urlKey]?.value || '';
  const curTheme = map[cfg.themeKey]?.value || '';
  const hist = parseJsonArr(map[cfg.histKey]?.value).map(normalizeHistEntry).filter(Boolean);
  const blacklist = parseJsonArr(map.wp_blacklist?.value);
  const blacklistSet = makeDedupSet(blacklist);
  const favs = parseJsonArr(map[cfg.favKey]?.value).filter((f) => f && f.url && !hasInDedupSet(blacklistSet, f.url));
  const seen = parseJsonArr(map[cfg.seenKey]?.value);
  const seenFps = parseJsonArr(map[seenFpsKey]?.value);
  const seenSet = makeDedupSet([curUrl, ...seen, ...seenFps, ...favs]);
  const histSet = makeDedupSet([curUrl, ...hist]);

  let queue = parseJsonArr(map[cfg.queueKey]?.value).filter((q) => {
    if (!q || !q.url || hasInDedupSet(blacklistSet, q.url) || hasInDedupSet(seenSet, q.url)) return false;
    if (skipSource && getWallpaperSourceKind(q.url) === skipSource) return false;
    return true;
  });
  let step = Number(map[cfg.stepKey]?.value || 0);
  let favIdx = Number(map[favIdxKey]?.value || 0);

  let picked = null;
  let usedFav = false;
  let warning = '';

  if (!skipSource && step >= 8 && favs.length > 0) {
    for (let off = 0; off < favs.length; off++) {
      const idx = (favIdx + off) % favs.length;
      const cand = favs[idx];
      if (cand && cand.url && !hasInDedupSet(histSet, cand.url)) {
        picked = cand;
        favIdx = (idx + 1) % favs.length;
        usedFav = true;
        step = 0;
        break;
      }
    }
  }

  if (!picked) {
    if (!queue.length) {
      const refilled = await refillQueue(env, kindKey, true);
      if (refilled.warning) warning = refilled.warning;
      queue = (refilled.queue || []).filter((q) => {
        if (!q || !q.url || hasInDedupSet(blacklistSet, q.url) || hasInDedupSet(seenSet, q.url)) return false;
        if (skipSource && getWallpaperSourceKind(q.url) === skipSource) return false;
        return true;
      });
    }
    if (queue.length) {
      picked = queue.shift();
      step += 1;
    }
  }

  // Fallback when all upstreams failed / cooled down: oldest unseen from seen -> favs -> hist
  if (!picked) {
    const oldestSeen = seen.slice(-15).filter((u) => u && u !== curUrl && !hasInDedupSet(blacklistSet, u) && (!skipSource || getWallpaperSourceKind(u) !== skipSource));
    if (oldestSeen.length) {
      picked = { url: oldestSeen[Math.floor(Math.random() * oldestSeen.length)], theme: '' };
    } else {
      const fbFav = favs.filter((f) => f.url !== curUrl && (!skipSource || getWallpaperSourceKind(f.url) !== skipSource));
      if (fbFav.length) {
        picked = fbFav[Math.floor(Math.random() * fbFav.length)];
        usedFav = true;
      } else {
        const fbHist = hist.filter((h) => h.url !== curUrl && !hasInDedupSet(blacklistSet, h.url) && (!skipSource || getWallpaperSourceKind(h.url) !== skipSource));
        if (fbHist.length) picked = fbHist[Math.floor(Math.random() * fbHist.length)];
      }
    }
  }

  if (!picked || !picked.url) return { warning: warning || '暂无可用壁纸' };
  const now = Date.now();
  const stmts = [
    upsertStmt(env, cfg.urlKey, picked.url, now),
    upsertStmt(env, cfg.themeKey, picked.theme || '', now),
    upsertStmt(env, cfg.queueKey, JSON.stringify(queue), now),
    upsertStmt(env, cfg.stepKey, String(step), now),
    upsertStmt(env, favIdxKey, String(favIdx), now),
  ];

  if (!usedFav) {
    stmts.push(
      upsertStmt(env, cfg.seenKey, JSON.stringify(pushSeenHot(seen, picked.url)), now),
      upsertStmt(env, seenFpsKey, JSON.stringify(pushSeenFps(seenFps, picked.url)), now),
    );
  }
  if (curUrl && curUrl !== picked.url && !hasInDedupSet(blacklistSet, curUrl)) {
    const nextHist = [{ url: curUrl, theme: curTheme }, ...hist.filter((h) => h.url !== curUrl && h.url !== picked.url && !hasInDedupSet(blacklistSet, h.url))].slice(0, WALLPAPER_HISTORY_LIMIT);
    stmts.push(upsertStmt(env, cfg.histKey, JSON.stringify(nextHist), now));
  }
  await env.DB.batch(stmts);

  if (queue.length <= WP_QUEUE_REFILL_THRESHOLD) {
    const refillPromise = refillQueue(env, kindKey, false).catch(() => {});
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(refillPromise);
    }
  }

  // Silently pre-warm queue[0] into CF 7-day edge cache (skip if its source is in cooldown)
  if (queue.length > 0 && queue[0] && queue[0].url && ctx && typeof ctx.waitUntil === 'function') {
    const nextUrl = queue[0].url;
    if (!isUrlInCooldown(nextUrl, map, now)) {
      ctx.waitUntil(
        fetchUpstreamImageCached(nextUrl, ctx, { allowAutoPoolOnly: true, timeoutMs: WP_PREWARM_TIMEOUT_MS }).catch(() => {})
      );
    }
  }

  return { warning };
}

async function purgeDeadWallpaperUrl(env, kindKey, deadUrl) {
  const cfg = WP_KIND_CFG[kindKey];
  const map = await getSettingsBatch(env, [cfg.favKey, cfg.seenKey, cfg.histKey, cfg.queueKey, 'wp_blacklist']);
  const now = Date.now();
  const prevBl = parseJsonArr(map.wp_blacklist?.value);
  const nextBl = [deadUrl, ...prevBl.filter((u) => u !== deadUrl)].slice(0, 500);
  const stmts = [
    upsertStmt(env, cfg.favKey, JSON.stringify(parseJsonArr(map[cfg.favKey]?.value).filter((f) => f && f.url !== deadUrl)), now),
    upsertStmt(env, cfg.seenKey, JSON.stringify(parseJsonArr(map[cfg.seenKey]?.value).filter((u) => u !== deadUrl)), now),
    upsertStmt(env, cfg.histKey, JSON.stringify(parseJsonArr(map[cfg.histKey]?.value).map(normalizeHistEntry).filter((h) => h && h.url !== deadUrl)), now),
    upsertStmt(env, cfg.queueKey, JSON.stringify(parseJsonArr(map[cfg.queueKey]?.value).filter((q) => q && q.url !== deadUrl)), now),
    upsertStmt(env, 'wp_blacklist', JSON.stringify(nextBl), now),
  ];
  await env.DB.batch(stmts);
}

async function refreshWallpapers(env, ctx) {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    await ensureSchema(env);
    const customMap = await getSettingsBatch(env, ['wp_custom_pc', 'wp_custom_mobile']);
    if (!customMap.wp_custom_pc?.value) await advanceWallpaperKind(env, 'pc', ctx);
    if (!customMap.wp_custom_mobile?.value) await advanceWallpaperKind(env, 'mobile', ctx);
  })().finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

async function getWallpaperMeta(env) {
  const map = await getSettingsBatch(env, [
    'bg_pc',
    'bg_mobile',
    'wp_custom_pc',
    'wp_custom_mobile',
    'wp_favorites_pc',
    'wp_favorites_mobile',
  ]);
  const curPc = map.bg_pc?.value || '';
  const curMobile = map.bg_mobile?.value || '';
  const customPc = map.wp_custom_pc?.value || '';
  const customMobile = map.wp_custom_mobile?.value || '';
  const favPc = parseJsonArr(map.wp_favorites_pc?.value);
  const favMobile = parseJsonArr(map.wp_favorites_mobile?.value);
  const wpVerPc = customPc
    ? `"custom-pc-${map.wp_custom_pc?.updated_at || 0}"`
    : (curPc ? `"pc-${map.bg_pc?.updated_at || 0}"` : '');
  const wpVerMobile = customMobile
    ? `"custom-mobile-${map.wp_custom_mobile?.updated_at || 0}"`
    : (curMobile ? `"mobile-${map.bg_mobile?.updated_at || 0}"` : '');
  return {
    likedPc: Boolean(curPc && favPc.some((f) => f && f.url === curPc)),
    likedMobile: Boolean(curMobile && favMobile.some((f) => f && f.url === curMobile)),
    directUrlPc: customPc || curPc || '',
    directUrlMobile: customMobile || curMobile || '',
    wpVerPc,
    wpVerMobile,
  };
}

async function fetchUpstreamImageCached(targetUrl, ctx, opts = {}) {
  const { allowAutoPoolOnly = false, timeoutMs = 15000 } = opts;
  try {
    const parsed = new URL(targetUrl);
    if (allowAutoPoolOnly && !isAllowedWallpaperHost(parsed.hostname)) {
      return { ok: false, status: 403 };
    }
    if (!allowAutoPoolOnly && !isValidPublicHttpUrl(targetUrl)) {
      return { ok: false, status: 403 };
    }
  } catch (_) {
    return { ok: false, status: 400 };
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://wallpaper-cache.internal/${encodeURIComponent(targetUrl)}`, { method: 'GET' });
  const cached = await cache.match(cacheKey);
  if (cached) return { ok: true, status: 200, res: cached };

  const headers = { 'User-Agent': BROWSER_UA };
  const referer = getDynamicReferer(targetUrl);
  if (referer) headers.Referer = referer;

  const imgRes = await fetch(targetUrl, {
    headers,
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!imgRes.ok) {
    return { ok: false, status: imgRes.status, res: imgRes };
  }
  // Post-redirect SSRF & host validation
  if (imgRes.url) {
    try {
      const finalHost = new URL(imgRes.url).hostname;
      if (allowAutoPoolOnly && !isAllowedWallpaperHost(finalHost)) return { ok: false, status: 403 };
      if (!allowAutoPoolOnly && !isValidPublicHttpUrl(imgRes.url)) return { ok: false, status: 403 };
    } catch (_) {
      return { ok: false, status: 502 };
    }
  }

  const ctype = (imgRes.headers.get('Content-Type') || '').toLowerCase();
  if (!ctype.startsWith('image/')) {
    return { ok: false, status: 502 };
  }

  const contentLen = Number(imgRes.headers.get('Content-Length') || 0);
  if (contentLen > WP_CF_MAX_CACHE_BYTES) {
    // Stream large custom images directly without buffering in Worker memory
    return { ok: true, status: 200, res: new Response(imgRes.body, { status: 200, headers: { 'Content-Type': ctype } }) };
  }

  const buf = await readBodyWithLimit(imgRes.body, WP_CF_MAX_CACHE_BYTES);
  if (!buf || buf.byteLength < 4096) {
    return { ok: false, status: 502 };
  }
  const cacheable = new Response(buf, {
    status: 200,
    headers: {
      'Content-Type': ctype,
      'Cache-Control': 'public, max-age=604800',
    },
  });
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(cache.put(cacheKey, cacheable.clone()));
  }
  return { ok: true, status: 200, res: new Response(buf, { status: 200, headers: { 'Content-Type': ctype } }) };
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshWallpapers(env, ctx));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/login') {
      return new Response(null, { status: 302, headers: withSecHeaders({ Location: '/' }) });
    }

    if (path === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /\n', {
        status: 200,
        headers: withSecHeaders({ 'Content-Type': 'text/plain; charset=utf-8' }),
      });
    }

    if (path === '/api/favicon') {
      return handleFaviconProxy(request, url, ctx);
    }

    if (path === '/api/config') {
      await ensureSchema(env);
      const [initialized, meta] = await Promise.all([isInitialized(env), getWallpaperMeta(env)]);
      return ok({ brandName: env.BRAND_NAME || 'AnimeNav', initialized, ...meta });
    }

    if (path === '/api/wallpaper') {
      await ensureSchema(env);
      const kindKey = url.searchParams.get('type') === 'mobile' ? 'mobile' : 'pc';
      const cfg = WP_KIND_CFG[kindKey];
      const map = await getSettingsBatch(env, [cfg.urlKey, cfg.customKey]);

      const customRow = map[cfg.customKey];
      if (customRow && customRow.value && isValidPublicHttpUrl(customRow.value)) {
        const etag = `"custom-${kindKey}-${customRow.updated_at || 0}"`;
        if (matchEtag(request.headers.get('If-None-Match'), etag)) {
          return new Response(null, { status: 304, headers: withSecHeaders({ ETag: etag, 'Cache-Control': 'no-cache, no-transform' }) });
        }
        try {
          const fetched = await fetchUpstreamImageCached(customRow.value, ctx);
          if (fetched.ok) {
            return new Response(fetched.res.body, {
              headers: withSecHeaders({
                'Content-Type': fetched.res.headers.get('Content-Type') || 'image/jpeg',
                'Content-Security-Policy': IMG_CSP,
                ETag: etag,
                'Cache-Control': 'no-cache, no-transform',
              }),
            });
          }
        } catch (_) {}
      }

      let row = map[cfg.urlKey];
      if (!row || !row.value) {
        await advanceWallpaperKind(env, kindKey, ctx);
        const reloaded = await getSettingsBatch(env, [cfg.urlKey]);
        row = reloaded[cfg.urlKey];
      } else if (Date.now() - Number(row.updated_at || 0) > WALLPAPER_TTL_MS) {
        ctx.waitUntil(advanceWallpaperKind(env, kindKey, ctx).catch(() => {}));
      }

      let target = row && row.value;
      if (!target) return new Response('No wallpaper available', { status: 502, headers: SEC_HEADERS });

      const etag = `"${kindKey}-${row.updated_at || 0}"`;
      if (matchEtag(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, {
          status: 304,
          headers: withSecHeaders({ ETag: etag, 'Cache-Control': 'no-cache, no-transform' }),
        });
      }

      let fetched = await fetchUpstreamImageCached(target, ctx, { allowAutoPoolOnly: true }).catch(() => ({ ok: false, status: 502 }));
      if (!fetched.ok && (fetched.status === 404 || fetched.status === 410)) {
        await purgeDeadWallpaperUrl(env, kindKey, target);
        await advanceWallpaperKind(env, kindKey, ctx);
        const reloaded = await getSettingsBatch(env, [cfg.urlKey]);
        row = reloaded[cfg.urlKey];
        target = row && row.value;
        if (target) {
          fetched = await fetchUpstreamImageCached(target, ctx, { allowAutoPoolOnly: true }).catch(() => ({ ok: false, status: 502 }));
        }
      } else if (!fetched.ok && (fetched.status === 429 || fetched.status === 403) && getWallpaperSourceKind(target) === 'wh') {
        const nowTs = Date.now();
        await env.DB.batch([upsertStmt(env, 'wp_wh_cooldown_until', String(nowTs + WP_WH_429_COOLDOWN_MS), nowTs)]);
        await advanceWallpaperKind(env, kindKey, ctx, 'wh');
        const reloaded = await getSettingsBatch(env, [cfg.urlKey]);
        row = reloaded[cfg.urlKey];
        target = row && row.value;
        if (target) {
          fetched = await fetchUpstreamImageCached(target, ctx, { allowAutoPoolOnly: true }).catch(() => ({ ok: false, status: 502 }));
        }
      }

      if (!fetched.ok) {
        const outStatus = fetched.status === 429 ? 429 : 502;
        return new Response('Failed to load wallpaper', { status: outStatus, headers: SEC_HEADERS });
      }
      return new Response(fetched.res.body, {
        headers: withSecHeaders({
          'Content-Type': fetched.res.headers.get('Content-Type') || 'image/jpeg',
          'Content-Security-Policy': IMG_CSP,
          ETag: `"${kindKey}-${(row && row.updated_at) || 0}"`,
          'Cache-Control': 'no-cache, no-transform',
        }),
      });
    }

    if (path === '/api/setup' && request.method === 'POST') {
      await ensureSchema(env);
      if (env.ADMIN_PASSWORD) return fail('管理员已通过环境变量配置', 403, 403);
      const body = await request.json().catch(() => ({}));
      const username = String(body.username || 'admin').trim();
      const password = String(body.password || '');
      if (!username || username.length > 64) return fail('账号长度需在 1-64 个字符之间');
      if (password.length < 6) return fail('密码长度至少为 6 位');

      const now = Date.now();
      const passHash = await hashPassword(password);
      const insertPass = await env.DB.prepare(
        'INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)'
      ).bind('admin_pass', passHash, now).run();

      if (!insertPass.meta || insertPass.meta.changes === 0) {
        return fail('已完成初始化，请直接登录', 403, 403);
      }

      const jwtSecret = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      await env.DB.batch([
        upsertStmt(env, 'admin_user', username, now),
        env.DB.prepare('INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)').bind('jwt_secret', jwtSecret, now),
      ]);

      const secret = await getSigningSecret(env);
      const token = await signToken({ sub: username, exp: Date.now() + 30 * 86400 * 1000 }, secret);
      return ok({ token, username });
    }

    if (path === '/api/login' && request.method === 'POST') {
      await ensureSchema(env);
      const ip = getClientIp(request);
      if (checkLoginRateLimit(ip)) {
        return fail('登录失败次数过多，请 10 分钟后再试', 429, 429);
      }
      const body = await request.json().catch(() => ({}));
      const inputUser = String(body.username || '').trim();
      const inputPass = String(body.password || '');

      if (env.ADMIN_PASSWORD) {
        const expectedUser = env.ADMIN_USERNAME || 'admin';
        const passMatch = await timingSafeEqualStr(inputPass, env.ADMIN_PASSWORD);
        if (inputUser !== expectedUser || !passMatch) {
          recordLoginFailure(ip);
          return fail('账号或密码错误', 1002);
        }
        clearLoginFailure(ip);
        const secret = await getSigningSecret(env);
        const token = await signToken({ sub: expectedUser, exp: Date.now() + 30 * 86400 * 1000 }, secret);
        return ok({ token, username: expectedUser });
      }

      const map = await getSettingsBatch(env, ['admin_user', 'admin_pass']);
      const savedPass = map.admin_pass?.value || '';
      if (!savedPass) return fail('请先初始化管理员账号', 1003);
      const expectedUser = map.admin_user?.value || env.ADMIN_USERNAME || 'admin';
      const passOk = inputUser === expectedUser && await verifyPassword(inputPass, savedPass);
      if (!passOk) {
        recordLoginFailure(ip);
        return fail('账号或密码错误', 1002);
      }
      clearLoginFailure(ip);
      const secret = await getSigningSecret(env);
      const token = await signToken({ sub: expectedUser, exp: Date.now() + 30 * 86400 * 1000 }, secret);
      return ok({ token, username: expectedUser });
    }

    if (path.startsWith('/api/panel/')) {
      await ensureSchema(env);
      const user = await requireAuth(request, env);
      if (!user) return fail('登录已过期，请重新登录', 1001, 401);
      const body = request.method === 'POST' ? await request.json().catch(() => ({})) : {};

      if (path === '/api/panel/itemIconGroup/getList') {
        const { results } = await env.DB.prepare('SELECT id, title, icon, sort FROM groups ORDER BY sort ASC, id ASC').all();
        return ok({ list: results });
      }

      if (path === '/api/panel/itemIconGroup/edit') {
        const title = String(body.title || '').trim().slice(0, 60);
        if (!title) return fail('分组名称不能为空');
        const sort = safeInt(body.sort, 1);
        try {
          if (body.id) {
            const hasIcon = typeof body.icon === 'string' && body.icon.trim() !== '';
            if (hasIcon) {
              const icon = body.icon.trim().slice(0, 120);
              await env.DB.prepare('UPDATE groups SET title=?, icon=?, sort=? WHERE id=?').bind(title, icon, sort, body.id).run();
              return ok({ id: body.id, title, icon, sort });
            }
            await env.DB.prepare('UPDATE groups SET title=?, sort=? WHERE id=?').bind(title, sort, body.id).run();
            return ok({ id: body.id, title, sort });
          }
          const icon = String(body.icon || 'material-symbols:folder-outline').slice(0, 120);
          const res = await env.DB.prepare('INSERT INTO groups (title, icon, sort, created_at) VALUES (?, ?, ?, ?)').bind(title, icon, sort, Date.now()).run();
          return ok({ id: res.meta.last_row_id, title, icon, sort });
        } catch (err) {
          if (String(err && err.message).includes('UNIQUE')) {
            return fail('分组名称已存在，请换一个名称');
          }
          throw err;
        }
      }

      if (path === '/api/panel/itemIconGroup/reorder') {
        const ids = Array.isArray(body.ids) ? body.ids.map(Number).filter(Boolean) : [];
        if (!ids.length) return ok();
        await env.DB.batch(ids.map((id, idx) => env.DB.prepare('UPDATE groups SET sort=? WHERE id=?').bind(idx + 1, id)));
        return ok();
      }

      if (path === '/api/panel/itemIconGroup/deletes') {
        const ids = Array.isArray(body.ids) ? body.ids.map(Number).filter(Boolean) : [];
        if (!ids.length) return ok();
        await env.DB.batch(ids.map((id) => env.DB.prepare('DELETE FROM groups WHERE id = ?').bind(id)));
        return ok();
      }

      if (path === '/api/panel/itemIcon/getListAllGroup') {
        const [gRes, iRes] = await env.DB.batch([
          env.DB.prepare('SELECT id, title, icon, sort FROM groups ORDER BY sort ASC, id ASC'),
          env.DB.prepare('SELECT id, group_id, title, url, icon_type, icon_src, icon_text, icon_bg, open_method, sort FROM items ORDER BY sort ASC, id ASC'),
        ]);
        const map = new Map();
        for (const g of gRes.results) map.set(g.id, { ...g, itemInfos: [] });
        for (const it of iRes.results) {
          if (map.has(it.group_id)) map.get(it.group_id).itemInfos.push(formatItem(it));
        }
        return ok({ list: Array.from(map.values()) });
      }

      if (path === '/api/panel/itemIcon/edit') {
        const gid = safeInt(body.itemIconGroupId, 0);
        const title = String(body.title || '').trim().slice(0, 120);
        const itemUrl = String(body.url || '').trim().slice(0, 2000);
        if (!gid || !title || !itemUrl) return fail('缺少必填字段');
        if (!/^https?:\/\//i.test(itemUrl)) return fail('网址必须以 http:// 或 https:// 开头');
        const ic = body.icon || {};
        const iconType = safeInt(ic.itemType, 2);
        const iconSrc = sanitizeIconSrc(ic.src);
        const iconText = String(ic.text || '').slice(0, 20);
        const iconBg = String(ic.backgroundColor || '').slice(0, 32);
        const openMethod = safeInt(body.openMethod, 2);
        const sort = safeInt(body.sort, 1);
        if (body.id) {
          await env.DB.prepare('UPDATE items SET group_id=?, title=?, url=?, icon_type=?, icon_src=?, icon_text=?, icon_bg=?, open_method=?, sort=? WHERE id=?')
            .bind(gid, title, itemUrl, iconType, iconSrc, iconText, iconBg, openMethod, sort, body.id).run();
          return ok({ id: body.id });
        }
        const res = await env.DB.prepare('INSERT INTO items (group_id, title, url, icon_type, icon_src, icon_text, icon_bg, open_method, sort, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
          .bind(gid, title, itemUrl, iconType, iconSrc, iconText, iconBg, openMethod, sort, Date.now()).run();
        return ok({ id: res.meta.last_row_id });
      }

      if (path === '/api/panel/itemIcon/deletes') {
        const ids = Array.isArray(body.ids) ? body.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0) : [];
        if (!ids.length) return ok();
        await env.DB.batch(ids.map((id) => env.DB.prepare('DELETE FROM items WHERE id = ?').bind(id)));
        return ok();
      }

      if (path === '/api/panel/itemIcon/reorder') {
        const gid = safeInt(body.groupId, 0);
        const ids = Array.isArray(body.ids) ? body.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0) : [];
        if (!gid || !ids.length) return ok();
        await env.DB.batch(
          ids.map((id, idx) => env.DB.prepare('UPDATE items SET sort = ? WHERE id = ? AND group_id = ?').bind(idx + 1, id, gid))
        );
        return ok();
      }

      if (path === '/api/panel/itemIcon/getSiteFaviconList') {
        try {
          const host = new URL(body.url).hostname;
          return ok({ list: [`/api/favicon?domain=${encodeURIComponent(host)}`] });
        } catch (_) {
          return ok({ list: [] });
        }
      }

      if (path === '/api/panel/itemIcon/downloadFavicon') {
        return ok({ iconUrl: String(body.url || '') });
      }

      if (path === '/api/panel/wallpaper/refresh') {
        const kindKey = body.type === 'mobile' ? 'mobile' : 'pc';
        const customUrl = await getSetting(env, WP_KIND_CFG[kindKey].customKey);
        if (customUrl) {
          return ok({ switched: false, ...(await getWallpaperMeta(env)), warning: '当前已锁定固定壁纸，请先在设置中清空固定外链' });
        }
        const res = await advanceWallpaperKind(env, kindKey, ctx);
        return ok({ ...(await getWallpaperMeta(env)), warning: res.warning || '' });
      }

      if (path === '/api/panel/wallpaper/prev') {
        const kindKey = body.type === 'mobile' ? 'mobile' : 'pc';
        const cfg = WP_KIND_CFG[kindKey];
        const map = await getSettingsBatch(env, [cfg.customKey, cfg.histKey]);
        if (map[cfg.customKey]?.value) {
          return ok({ switched: false, ...(await getWallpaperMeta(env)), warning: '当前已锁定固定壁纸，请先在设置中清空固定外链' });
        }
        const hist = parseJsonArr(map[cfg.histKey]?.value).map(normalizeHistEntry).filter(Boolean);
        if (!hist.length) return fail('暂无上一张壁纸记录');
        const prevItem = hist[0];
        const now = Date.now();
        await env.DB.batch([
          upsertStmt(env, cfg.urlKey, prevItem.url, now),
          upsertStmt(env, cfg.themeKey, prevItem.theme || '', now),
          upsertStmt(env, cfg.histKey, JSON.stringify(hist.slice(1)), now),
        ]);
        return ok({ switched: true, ...(await getWallpaperMeta(env)) });
      }

      if (path === '/api/panel/wallpaper/feedback') {
        const action = String(body.action || '');
        if (action !== 'like' && action !== 'dislike') return fail('无效的反馈类型');
        const kindKey = body.type === 'mobile' ? 'mobile' : 'pc';
        const cfg = WP_KIND_CFG[kindKey];
        const seenFpsKey = `wp_seen_fps_${kindKey}`;
        const map = await getSettingsBatch(env, [cfg.customKey, cfg.urlKey, cfg.themeKey, 'wp_theme_weights', 'wp_blacklist', cfg.favKey, cfg.queueKey, cfg.seenKey, seenFpsKey]);
        if (map[cfg.customKey]?.value) {
          return ok({ action, liked: false, ...(await getWallpaperMeta(env)), warning: '当前已锁定固定壁纸，不支持点赞或拉黑' });
        }
        const curUrl = map[cfg.urlKey]?.value || '';
        const curTheme = map[cfg.themeKey]?.value || '';
        const weights = parseJsonObj(map.wp_theme_weights?.value);
        const blacklist = parseJsonArr(map.wp_blacklist?.value);
        const favs = parseJsonArr(map[cfg.favKey]?.value);
        const queue = parseJsonArr(map[cfg.queueKey]?.value);
        const now = Date.now();
        const stmts = [];
        let newWeight = null;
        let finalAction = action;
        let likedNow = false;
        let warning = '';

        if (action === 'like' && curUrl) {
          const alreadyLiked = favs.some((f) => f && f.url === curUrl);
          if (alreadyLiked) {
            finalAction = 'unlike';
            likedNow = false;
            const curSeen = parseJsonArr(map[cfg.seenKey]?.value);
            const curSeenFps = parseJsonArr(map[seenFpsKey]?.value);
            stmts.push(
              upsertStmt(env, cfg.favKey, JSON.stringify(favs.filter((f) => f && f.url !== curUrl)), now),
              upsertStmt(env, cfg.seenKey, JSON.stringify(pushSeenHot(curSeen, curUrl)), now),
              upsertStmt(env, seenFpsKey, JSON.stringify(pushSeenFps(curSeenFps, curUrl)), now),
            );
            if (curTheme) {
              const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
              newWeight = Math.max(1, curW - 6);
              weights[curTheme] = newWeight;
              stmts.push(upsertStmt(env, 'wp_theme_weights', JSON.stringify(weights), now));
            }
          } else {
            likedNow = true;
            const nextFavs = [{ url: curUrl, theme: curTheme || '' }, ...favs.filter((f) => f && f.url !== curUrl)].slice(0, 100);
            stmts.push(upsertStmt(env, cfg.favKey, JSON.stringify(nextFavs), now));
            if (blacklist.includes(curUrl)) {
              stmts.push(upsertStmt(env, 'wp_blacklist', JSON.stringify(blacklist.filter((u) => u !== curUrl)), now));
            }
            if (curTheme) {
              const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
              newWeight = Math.min(50, curW + 6);
              weights[curTheme] = newWeight;
              stmts.push(upsertStmt(env, 'wp_theme_weights', JSON.stringify(weights), now));
            }
          }
        }

        if (action === 'dislike' && curUrl) {
          const nextBl = [curUrl, ...blacklist.filter((u) => u !== curUrl)].slice(0, 500);
          const nextFavs = favs.filter((f) => f && f.url !== curUrl);
          const nextQueue = queue.filter((q) => q && q.url !== curUrl && (!curTheme || q.theme !== curTheme));
          stmts.push(upsertStmt(env, 'wp_blacklist', JSON.stringify(nextBl), now));
          stmts.push(upsertStmt(env, cfg.favKey, JSON.stringify(nextFavs), now));
          stmts.push(upsertStmt(env, cfg.queueKey, JSON.stringify(nextQueue), now));
          if (curTheme) {
            const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
            newWeight = Math.max(1, curW - 4);
            weights[curTheme] = newWeight;
            stmts.push(upsertStmt(env, 'wp_theme_weights', JSON.stringify(weights), now));
          }
        }

        if (stmts.length) await env.DB.batch(stmts);
        if (action === 'dislike') {
          const adv = await advanceWallpaperKind(env, kindKey, ctx);
          if (adv.warning) warning = adv.warning;
        }
        return ok({ action: finalAction, liked: likedNow, theme: curTheme, weight: newWeight, refreshed: action === 'dislike', warning, ...(await getWallpaperMeta(env)) });
      }

      if (path === '/api/panel/wallpaper/config/get') {
        const map = await getSettingsBatch(env, ['wp_themes', 'wp_categories', 'wp_custom_pc', 'wp_custom_mobile']);
        const cat = map.wp_categories?.value || '010';
        return ok({
          themes: map.wp_themes?.value || '',
          categories: ['010', '100', '110', '111'].includes(cat) ? cat : '010',
          customPc: map.wp_custom_pc?.value || '',
          customMobile: map.wp_custom_mobile?.value || '',
        });
      }

      if (path === '/api/panel/wallpaper/config/save') {
        const themes = String(body.themes || '').trim().slice(0, 1000);
        const categories = ['010', '100', '110', '111'].includes(String(body.categories || '')) ? String(body.categories) : '010';
        const customPc = String(body.customPc || '').trim().slice(0, 500);
        const customMobile = String(body.customMobile || '').trim().slice(0, 500);
        if (customPc && !isValidPublicHttpUrl(customPc)) return fail('桌面壁纸外链必须为合法的公网 http(s) 链接');
        if (customMobile && !isValidPublicHttpUrl(customMobile)) return fail('手机壁纸外链必须为合法的公网 http(s) 链接');

        const prev = await getSettingsBatch(env, ['wp_themes', 'wp_categories', 'wp_custom_pc', 'wp_custom_mobile']);
        const changedPool = (prev.wp_themes?.value || '') !== themes || (prev.wp_categories?.value || '010') !== categories;
        const now = Date.now();
        const stmts = [
          upsertStmt(env, 'wp_themes', themes, now),
          upsertStmt(env, 'wp_categories', categories, now),
        ];
        if ((prev.wp_custom_pc?.value || '') !== customPc) {
          stmts.push(upsertStmt(env, 'wp_custom_pc', customPc, now));
        }
        if ((prev.wp_custom_mobile?.value || '') !== customMobile) {
          stmts.push(upsertStmt(env, 'wp_custom_mobile', customMobile, now));
        }

        if (changedPool) {
          stmts.push(
            upsertStmt(env, 'wp_queue_pc', '[]', now),
            upsertStmt(env, 'wp_queue_mobile', '[]', now),
            upsertStmt(env, 'wp_refill_until_pc', '0', now),
            upsertStmt(env, 'wp_refill_until_mobile', '0', now),
            upsertStmt(env, 'wp_page_cursors', '{}', now),
          );
        }
        await env.DB.batch(stmts);
        let warning = '';
        const kindKey = body.type === 'mobile' ? 'mobile' : 'pc';
        const hasCustomForKind = kindKey === 'mobile' ? Boolean(customMobile) : Boolean(customPc);
        if (body.refreshNow && !hasCustomForKind) {
          const adv = await advanceWallpaperKind(env, kindKey, ctx);
          if (adv.warning) warning = adv.warning;
        }
        return ok({ ...(await getWallpaperMeta(env)), warning });
      }

      if (path === '/api/panel/import') {
        const groupsIn = Array.isArray(body.groups) ? body.groups : [];
        if (!groupsIn.length) return fail('没有可导入的数据');
        const totalIn = groupsIn.reduce((acc, g) => acc + (Array.isArray(g && g.items) ? g.items.length : 0), 0);
        if (totalIn > 500) return fail('单次导入最多支持 500 条书签，请分批导入');
        const replaceMode = body.mode === 'replace';
        if (replaceMode) {
          let validCount = 0;
          for (const g of groupsIn) {
            for (const it of (Array.isArray(g && g.items) ? g.items : [])) {
              const t = String(it && it.title || '').trim();
              const u = String(it && it.url || '').trim();
              if (t && /^https?:\/\//i.test(u)) validCount++;
            }
          }
          if (!validCount) return fail('未解析到有效书签，已取消覆盖以保护现有数据');
        }
        const now = Date.now();
        let existingGroups = [];
        let existingItems = [];
        if (replaceMode) {
          await env.DB.batch([
            env.DB.prepare('DELETE FROM items'),
            env.DB.prepare('DELETE FROM groups'),
          ]);
        } else {
          const [gRes, iRes] = await env.DB.batch([
            env.DB.prepare('SELECT id, title, sort FROM groups'),
            env.DB.prepare('SELECT group_id, url, sort FROM items'),
          ]);
          existingGroups = gRes.results || [];
          existingItems = iRes.results || [];
        }
        const groupMap = new Map(existingGroups.map((g) => [g.title, g.id]));
        let nextGroupSort = existingGroups.reduce((m, g) => Math.max(m, Number(g.sort || 0)), 0) + 1;

        const existingKeySet = new Set(existingItems.map((it) => `${it.group_id}|${it.url}`));
        const groupMaxSort = new Map();
        for (const it of existingItems) {
          groupMaxSort.set(it.group_id, Math.max(groupMaxSort.get(it.group_id) || 0, Number(it.sort || 0)));
        }

        let addedGroups = 0;
        let addedItems = 0;
        let skippedItems = 0;
        const insertStmts = [];

        for (const g of groupsIn) {
          const gTitle = String(g.title || '未分类').trim().slice(0, 40) || '未分类';
          let gid = groupMap.get(gTitle);
          if (!gid) {
            const res = await env.DB.prepare(
              'INSERT INTO groups (title, icon, sort, created_at) VALUES (?, ?, ?, ?)'
            ).bind(gTitle, 'material-symbols:folder-outline', nextGroupSort++, now).run();
            gid = res.meta.last_row_id;
            groupMap.set(gTitle, gid);
            addedGroups++;
          }
          let nextSort = (groupMaxSort.get(gid) || 0) + 1;
          const itemsIn = Array.isArray(g.items) ? g.items : [];
          for (const it of itemsIn) {
            const title = String(it.title || '').trim().slice(0, 80);
            const itemUrl = String(it.url || '').trim();
            if (!title || !/^https?:\/\//i.test(itemUrl)) continue;
            const key = `${gid}|${itemUrl}`;
            if (existingKeySet.has(key)) {
              skippedItems++;
              continue;
            }
            existingKeySet.add(key);
            let iconSrc = sanitizeIconSrc(it.icon && it.icon.src);
            if (!iconSrc || iconSrc.includes('s2/favicons')) {
              try {
                const host = new URL(itemUrl).hostname;
                iconSrc = `/api/favicon?domain=${encodeURIComponent(host)}`;
              } catch (_) {}
            }
            insertStmts.push(
              env.DB.prepare(
                'INSERT INTO items (group_id, title, url, icon_type, icon_src, icon_text, icon_bg, open_method, sort, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
              ).bind(gid, title, itemUrl, 2, iconSrc, '', '', 2, nextSort++, now)
            );
            addedItems++;
          }
          groupMaxSort.set(gid, nextSort - 1);
        }
        for (let i = 0; i < insertStmts.length; i += 100) {
          await env.DB.batch(insertStmts.slice(i, i + 100));
        }
        return ok({ addedGroups, addedItems, skippedItems });
      }

      return fail('Unknown endpoint', 404, 404);
    }

    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    for (const [k, v] of Object.entries(SEC_HEADERS)) headers.set(k, v);
    return new Response(assetRes.body, { status: assetRes.status, headers });
  },
};
