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
const SCHEMA_MIGRATIONS = [
  // Future incremental migrations: { version: 2, statements: ['ALTER TABLE ...'] }
];

let schemaReady = false;
let refreshInFlight = null;
const WALLPAPER_TTL_MS = 3600 * 1000;
const WALLPAPER_HISTORY_LIMIT = 10;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

function ok(data = null) {
  return json({ code: 0, msg: 'ok', data });
}

function fail(msg, code = 1, status = 200) {
  return json({ code, msg, data: null }, status);
}

async function ensureSchema(env) {
  if (schemaReady || !env.DB) return;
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
        try {
          await env.DB.prepare(sql).run();
        } catch (_) {}
      }
      await env.DB.prepare(
        'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at'
      ).bind('schema_version', String(mig.version), Date.now()).run();
      curVer = mig.version;
    }
  }
  schemaReady = true;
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

async function setSetting(env, key, value, now = Date.now()) {
  await env.DB.prepare(
    'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at'
  ).bind(key, String(value), now).run();
}

async function getHistory(env, histKey) {
  const raw = await getSetting(env, histKey);
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr.filter((u) => typeof u === 'string' && u) : [];
  } catch (_) {
    return [];
  }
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
    const [body, sig] = token.split('.');
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('HMAC', key, b64urlDecode(sig), enc.encode(body));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
    if (payload.exp && Date.now() > payload.exp) return null;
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
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) {
    return false;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(d)) return false;
  if (d === 'localhost' || d.endsWith('.local') || d.endsWith('.internal') || d.endsWith('.lan') || d.endsWith('.arpa') || d.endsWith('.home')) {
    return false;
  }
  return true;
}

function isTinyPng(buf) {
  const bytes = new Uint8Array(buf);
  if (bytes.length < 24) return false;
  if (bytes[0] !== 0x89 || bytes[1] !== 0x50 || bytes[2] !== 0x4e || bytes[3] !== 0x47) return false;
  const width = (bytes[16] << 24) | (bytes[17] << 16) | (bytes[18] << 8) | bytes[19];
  const height = (bytes[20] << 24) | (bytes[21] << 16) | (bytes[22] << 8) | bytes[23];
  return width <= 16 && height <= 16;
}

async function handleFaviconProxy(request, url, ctx) {
  const rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  if (!isValidPublicDomain(rawDomain)) {
    return new Response('Invalid domain', { status: 400 });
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
        headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' },
        redirect: 'follow',
      });
      if (!res.ok) continue;
      const ctype = (res.headers.get('Content-Type') || '').toLowerCase();
      if (ctype && !ctype.includes('image') && !ctype.includes('icon') && !ctype.includes('octet-stream')) continue;
      const buf = await res.arrayBuffer();
      if (!buf || buf.byteLength < 64) continue;
      if (src.skipTinyPng && isTinyPng(buf)) continue;

      const out = new Response(buf, {
        status: 200,
        headers: {
          'Content-Type': ctype && ctype.includes('image') ? ctype : 'image/x-icon',
          'Cache-Control': 'public, max-age=604800',
        },
      });
      ctx.waitUntil(cache.put(cacheKey, out.clone()));
      return out;
    } catch (_) {}
  }

  const notFound = new Response('Favicon not found', {
    status: 404,
    headers: { 'Cache-Control': 'public, max-age=3600' },
  });
  ctx.waitUntil(cache.put(cacheKey, notFound.clone()));
  return notFound;
}

function parseThemesList(raw) {
  if (!raw || !raw.trim()) return DEFAULT_ANIME_THEMES;
  const list = raw
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 30);
  return list.length ? list : DEFAULT_ANIME_THEMES;
}

function isSharpWallpaper(it, minBytes, maxBytes) {
  if (!it || !it.path) return false;
  const size = Number(it.file_size || 0);
  if (size < minBytes || (maxBytes && size > maxBytes)) return false;
  if ((it.file_type || '').toLowerCase() === 'image/png') return true;
  const w = Number(it.dimension_x || 0);
  const h = Number(it.dimension_y || 0);
  if (w > 0 && h > 0) {
    const mp = (w * h) / 1000000;
    if (size / mp < 260 * 1024) return false;
  }
  return true;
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

async function getJsonObject(env, key) {
  const raw = await getSetting(env, key);
  if (!raw) return {};
  try {
    const obj = JSON.parse(raw);
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : {};
  } catch (_) {
    return {};
  }
}

async function getJsonArray(env, key) {
  const raw = await getSetting(env, key);
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch (_) {
    return [];
  }
}

async function fetchWallhavenBatch(params, themes, weights, minBytes, maxBytes, seenSet, blacklistSet) {
  const randTheme = pickWeightedTheme(themes, weights);
  const useToplist = Math.random() < 0.45;
  for (const theme of [randTheme, null]) {
    const maxPage = theme ? (useToplist ? 2 : 4) : (useToplist ? 4 : 8);
    const page = String(1 + Math.floor(Math.random() * maxPage));
    const q = new URLSearchParams({
      ...params,
      sorting: useToplist ? 'toplist' : 'favorites',
      order: 'desc',
      page,
    });
    if (useToplist) q.set('topRange', '1y');
    if (theme) q.set('q', theme);
    try {
      const res = await fetch(`https://wallhaven.cc/api/v1/search?${q.toString()}`, {
        headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' },
      });
      if (!res.ok) continue;
      const body = await res.json();
      const items = Array.isArray(body.data) ? body.data : [];
      const valid = items.filter((it) => isSharpWallpaper(it, minBytes, maxBytes) && !(blacklistSet && blacklistSet.has(it.path)));
      if (valid.length) {
        valid.sort((a, b) => (b.favorites || 0) - (a.favorites || 0));
        const topHalf = valid.slice(0, Math.max(1, Math.ceil(valid.length / 2)));
        const unseen = seenSet && seenSet.size ? topHalf.filter((it) => !seenSet.has(it.path)) : topHalf;
        const basePool = unseen.length ? unseen : topHalf;
        const pngs = shuffleArr(basePool.filter((it) => (it.file_type || '').toLowerCase() === 'image/png'));
        const others = shuffleArr(basePool.filter((it) => (it.file_type || '').toLowerCase() !== 'image/png'));
        const combined = [...pngs, ...others].slice(0, 10);
        return combined.map((it) => ({ url: it.path, theme: theme || '' }));
      }
    } catch (_) {}
  }
  return [];
}

async function fetchBestBatch(baseParams, themes, weights, primaryAtleast, fallbackAtleast, minBytes, maxBytes, relaxMaxBytes, seenSet, blacklistSet) {
  let batch = await fetchWallhavenBatch({ ...baseParams, atleast: primaryAtleast }, themes, weights, minBytes, maxBytes, seenSet, blacklistSet);
  if (batch.length) return batch;
  batch = await fetchWallhavenBatch({ ...baseParams, atleast: fallbackAtleast }, themes, weights, minBytes, maxBytes, seenSet, blacklistSet);
  if (batch.length) return batch;
  return fetchWallhavenBatch({ ...baseParams, atleast: fallbackAtleast }, themes, weights, minBytes, relaxMaxBytes, seenSet, blacklistSet);
}

const WP_KIND_CFG = {
  pc: {
    urlKey: 'bg_pc',
    themeKey: 'bg_pc_theme',
    histKey: 'bg_pc_history',
    queueKey: 'wp_queue_pc',
    favKey: 'wp_favorites_pc',
    stepKey: 'wp_step_pc',
    ratios: '16x9,16x10',
    primary: '3840x2160',
    fallback: '2560x1440',
    minBytes: 1200 * 1024,
    maxBytes: 5 * 1024 * 1024,
    relaxMaxBytes: 8 * 1024 * 1024,
  },
  mobile: {
    urlKey: 'bg_mobile',
    themeKey: 'bg_mobile_theme',
    histKey: 'bg_mobile_history',
    queueKey: 'wp_queue_mobile',
    favKey: 'wp_favorites_mobile',
    stepKey: 'wp_step_mobile',
    ratios: '9x16,10x16',
    primary: '1440x2560',
    fallback: '1080x1920',
    minBytes: 600 * 1024,
    maxBytes: 2560 * 1024,
    relaxMaxBytes: 4 * 1024 * 1024,
  },
};

async function refillQueue(env, kindKey, force = false) {
  const cfg = WP_KIND_CFG[kindKey];
  const now = Date.now();
  if (!force) {
    const until = Number(await getSetting(env, 'wp_refill_until') || 0);
    if (now < until) return null;
  }
  await setSetting(env, 'wp_refill_until', String(now + 30000), now);

  const [curUrl, rawThemes, rawCats, weights, blacklist, seen, existingQueue] = await Promise.all([
    getSetting(env, cfg.urlKey),
    getSetting(env, 'wp_themes'),
    getSetting(env, 'wp_categories'),
    getJsonObject(env, 'wp_theme_weights'),
    getHistory(env, 'wp_blacklist'),
    getHistory(env, 'wp_seen'),
    getJsonArray(env, cfg.queueKey),
  ]);
  const themes = parseThemesList(rawThemes);
  const categories = ['010', '100', '110', '111'].includes(rawCats) ? rawCats : '010';
  const blacklistSet = new Set(blacklist);
  const seenSet = new Set([curUrl, ...seen, ...existingQueue.map((q) => q && q.url)].filter(Boolean));

  const freshBatch = await fetchBestBatch(
    { categories, purity: '100', ratios: cfg.ratios },
    themes,
    weights,
    cfg.primary,
    cfg.fallback,
    cfg.minBytes,
    cfg.maxBytes,
    cfg.relaxMaxBytes,
    seenSet,
    blacklistSet
  );
  if (!freshBatch.length) return existingQueue;

  const map = new Map();
  for (const item of [...existingQueue, ...freshBatch]) {
    if (item && item.url && item.url !== curUrl && !blacklistSet.has(item.url) && !map.has(item.url)) {
      map.set(item.url, { url: item.url, theme: item.theme || '' });
    }
  }
  const merged = shuffleArr(Array.from(map.values())).slice(0, 15);
  await setSetting(env, cfg.queueKey, JSON.stringify(merged), Date.now());
  return merged;
}

async function advanceWallpaperKind(env, kindKey, ctx) {
  const cfg = WP_KIND_CFG[kindKey];
  const [curUrl, hist, queueRaw, favsRaw, seen, blacklist, stepRaw] = await Promise.all([
    getSetting(env, cfg.urlKey),
    getHistory(env, cfg.histKey),
    getJsonArray(env, cfg.queueKey),
    getJsonArray(env, cfg.favKey),
    getHistory(env, 'wp_seen'),
    getHistory(env, 'wp_blacklist'),
    getSetting(env, cfg.stepKey),
  ]);
  const blacklistSet = new Set(blacklist);
  let queue = queueRaw.filter((q) => q && q.url && q.url !== curUrl && !blacklistSet.has(q.url));
  const favs = favsRaw.filter((f) => f && f.url && !blacklistSet.has(f.url));
  let step = Number(stepRaw || 0);
  let picked = null;
  let usedFav = false;

  if (step >= 4 && favs.length > 0) {
    const favPool = favs.filter((f) => f.url !== curUrl);
    if (favPool.length) {
      picked = favPool[Math.floor(Math.random() * favPool.length)];
      usedFav = true;
      step = 0;
    }
  }

  if (!picked) {
    if (!queue.length) {
      queue = (await refillQueue(env, kindKey, true)) || [];
      queue = queue.filter((q) => q && q.url && q.url !== curUrl && !blacklistSet.has(q.url));
    }
    if (queue.length) {
      picked = queue.shift();
      step += 1;
    }
  }

  if (!picked || !picked.url) return;
  const now = Date.now();
  const stmts = [
    env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.urlKey, picked.url, now),
    env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.themeKey, picked.theme || '', now),
    env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.queueKey, JSON.stringify(queue), now),
    env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.stepKey, String(step), now),
  ];

  if (!usedFav) {
    const nextSeen = [picked.url, ...seen.filter((u) => u !== picked.url)].slice(0, 300);
    stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_seen', JSON.stringify(nextSeen), now));
  }
  if (curUrl && curUrl !== picked.url && !blacklistSet.has(curUrl)) {
    const nextHist = [curUrl, ...hist.filter((u) => u !== curUrl && u !== picked.url && !blacklistSet.has(u))].slice(0, WALLPAPER_HISTORY_LIMIT);
    stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.histKey, JSON.stringify(nextHist), now));
  }
  await env.DB.batch(stmts);

  if (queue.length <= 2) {
    const refillPromise = refillQueue(env, kindKey, false).catch(() => {});
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(refillPromise);
    }
  }
}

async function refreshWallpapers(env, ctx) {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    await ensureSchema(env);
    await advanceWallpaperKind(env, 'pc', ctx);
    await advanceWallpaperKind(env, 'mobile', ctx);
  })().finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

async function getLikedFlags(env) {
  const [curPc, curMobile, favPc, favMobile] = await Promise.all([
    getSetting(env, 'bg_pc'),
    getSetting(env, 'bg_mobile'),
    getJsonArray(env, 'wp_favorites_pc'),
    getJsonArray(env, 'wp_favorites_mobile'),
  ]);
  return {
    likedPc: Boolean(curPc && favPc.some((f) => f && f.url === curPc)),
    likedMobile: Boolean(curMobile && favMobile.some((f) => f && f.url === curMobile)),
  };
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshWallpapers(env, ctx));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/favicon') {
      return handleFaviconProxy(request, url, ctx);
    }

    if (path === '/api/config') {
      await ensureSchema(env);
      const [initialized, likedFlags] = await Promise.all([isInitialized(env), getLikedFlags(env)]);
      return ok({ brandName: env.BRAND_NAME || 'AnimeNav', initialized, ...likedFlags });
    }

    if (path === '/api/wallpaper') {
      await ensureSchema(env);
      const isMobile = url.searchParams.get('type') === 'mobile';
      const kind = isMobile ? 'bg_mobile' : 'bg_pc';
      const customKey = isMobile ? 'wp_custom_mobile' : 'wp_custom_pc';

      const customRow = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(customKey).first();
      if (customRow && customRow.value && /^https?:\/\//i.test(customRow.value)) {
        const etag = `"custom-${kind}-${customRow.updated_at || 0}"`;
        if (request.headers.get('If-None-Match') === etag) {
          return new Response(null, { status: 304, headers: { 'ETag': etag, 'Cache-Control': 'no-cache, no-transform' } });
        }
        const customRes = await fetch(customRow.value, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
        if (customRes.ok) {
          return new Response(customRes.body, {
            headers: {
              'Content-Type': customRes.headers.get('Content-Type') || 'image/jpeg',
              'ETag': etag,
              'Cache-Control': 'no-cache, no-transform',
            },
          });
        }
      }

      let row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      if (!row || !row.value) {
        await refreshWallpapers(env, ctx);
        row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      } else if (Date.now() - Number(row.updated_at || 0) > WALLPAPER_TTL_MS) {
        ctx.waitUntil(refreshWallpapers(env, ctx));
      }
      let target = row && row.value;
      if (!target) return new Response('No wallpaper available', { status: 502 });

      const etag = `"${kind}-${row.updated_at || 0}"`;
      if (request.headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            'ETag': etag,
            'Cache-Control': 'no-cache, no-transform',
          },
        });
      }

      let imgRes = await fetch(target, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
      if (!imgRes.ok) {
        await refreshWallpapers(env, ctx);
        row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
        target = row && row.value;
        if (target) {
          imgRes = await fetch(target, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
        }
      }
      if (!imgRes.ok) return new Response('Failed to load wallpaper', { status: 502 });
      return new Response(imgRes.body, {
        headers: {
          'Content-Type': imgRes.headers.get('Content-Type') || 'image/jpeg',
          'ETag': `"${kind}-${(row && row.updated_at) || 0}"`,
          'Cache-Control': 'no-cache, no-transform',
        },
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
        env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('admin_user', username, now),
        env.DB.prepare('INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)').bind('jwt_secret', jwtSecret, now),
      ]);

      const secret = await getSigningSecret(env);
      const token = await signToken({ sub: username, exp: Date.now() + 30 * 86400 * 1000 }, secret);
      return ok({ token, username });
    }

    if (path === '/api/login' && request.method === 'POST') {
      await ensureSchema(env);
      const body = await request.json().catch(() => ({}));
      const inputUser = String(body.username || '').trim();
      const inputPass = String(body.password || '');

      if (env.ADMIN_PASSWORD) {
        const expectedUser = env.ADMIN_USERNAME || 'admin';
        if (inputUser !== expectedUser || inputPass !== env.ADMIN_PASSWORD) {
          return fail('账号或密码错误', 1002);
        }
        const secret = await getSigningSecret(env);
        const token = await signToken({ sub: expectedUser, exp: Date.now() + 30 * 86400 * 1000 }, secret);
        return ok({ token, username: expectedUser });
      }

      const [savedUser, savedPass] = await Promise.all([
        getSetting(env, 'admin_user'),
        getSetting(env, 'admin_pass'),
      ]);
      if (!savedPass) return fail('请先初始化管理员账号', 1003);
      const expectedUser = savedUser || env.ADMIN_USERNAME || 'admin';
      const passOk = inputUser === expectedUser && await verifyPassword(inputPass, savedPass);
      if (!passOk) return fail('账号或密码错误', 1002);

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
        const title = String(body.title || '').trim();
        if (!title) return fail('分组名称不能为空');
        const icon = String(body.icon || 'material-symbols:folder-outline');
        const sort = Number(body.sort || 1);
        if (body.id) {
          await env.DB.prepare('UPDATE groups SET title=?, icon=?, sort=? WHERE id=?').bind(title, icon, sort, body.id).run();
          return ok({ id: body.id, title, icon, sort });
        }
        const res = await env.DB.prepare('INSERT INTO groups (title, icon, sort, created_at) VALUES (?, ?, ?, ?)').bind(title, icon, sort, Date.now()).run();
        return ok({ id: res.meta.last_row_id, title, icon, sort });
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
        for (const g of gRes.results) {
          map.set(g.id, { ...g, itemInfos: [] });
        }
        for (const it of iRes.results) {
          if (map.has(it.group_id)) map.get(it.group_id).itemInfos.push(formatItem(it));
        }
        return ok({ list: Array.from(map.values()) });
      }

      if (path === '/api/panel/itemIcon/edit') {
        const gid = Number(body.itemIconGroupId);
        const title = String(body.title || '').trim();
        const itemUrl = String(body.url || '').trim();
        if (!gid || !title || !itemUrl) return fail('缺少必填字段');
        const ic = body.icon || {};
        const iconType = Number(ic.itemType || 2);
        const iconSrc = String(ic.src || '');
        const iconText = String(ic.text || '');
        const iconBg = String(ic.backgroundColor || '');
        const openMethod = Number(body.openMethod || 2);
        const sort = Number(body.sort || 1);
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
        const ids = Array.isArray(body.ids) ? body.ids.map(Number).filter(Boolean) : [];
        if (!ids.length) return ok();
        await env.DB.batch(ids.map((id) => env.DB.prepare('DELETE FROM items WHERE id = ?').bind(id)));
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
        await refreshWallpapers(env, ctx);
        return ok(await getLikedFlags(env));
      }

      if (path === '/api/panel/wallpaper/feedback') {
        const action = String(body.action || '');
        if (action !== 'like' && action !== 'dislike') return fail('无效的反馈类型');
        const kindKey = body.type === 'mobile' ? 'mobile' : 'pc';
        const cfg = WP_KIND_CFG[kindKey];
        const [curUrl, curTheme, weights, blacklist, favs, queue] = await Promise.all([
          getSetting(env, cfg.urlKey),
          getSetting(env, cfg.themeKey),
          getJsonObject(env, 'wp_theme_weights'),
          getHistory(env, 'wp_blacklist'),
          getJsonArray(env, cfg.favKey),
          getJsonArray(env, cfg.queueKey),
        ]);
        const now = Date.now();
        const stmts = [];
        let newWeight = null;
        let finalAction = action;
        let likedNow = false;
        if (action === 'like' && curUrl) {
          const alreadyLiked = favs.some((f) => f && f.url === curUrl);
          if (alreadyLiked) {
            finalAction = 'unlike';
            likedNow = false;
            const nextFavs = favs.filter((f) => f && f.url !== curUrl);
            stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.favKey, JSON.stringify(nextFavs), now));
            if (curTheme) {
              const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
              newWeight = Math.max(1, curW - 6);
              weights[curTheme] = newWeight;
              stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_theme_weights', JSON.stringify(weights), now));
            }
          } else {
            likedNow = true;
            const nextFavs = [{ url: curUrl, theme: curTheme || '' }, ...favs.filter((f) => f && f.url !== curUrl)].slice(0, 100);
            stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.favKey, JSON.stringify(nextFavs), now));
            if (blacklist.includes(curUrl)) {
              const nextBl = blacklist.filter((u) => u !== curUrl);
              stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_blacklist', JSON.stringify(nextBl), now));
            }
            if (curTheme) {
              const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
              newWeight = Math.min(50, curW + 6);
              weights[curTheme] = newWeight;
              stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_theme_weights', JSON.stringify(weights), now));
            }
          }
        }
        if (action === 'dislike' && curUrl) {
          const nextBl = [curUrl, ...blacklist.filter((u) => u !== curUrl)].slice(0, 500);
          const nextFavs = favs.filter((f) => f && f.url !== curUrl);
          const nextQueue = queue.filter((q) => q && q.url !== curUrl && (!curTheme || q.theme !== curTheme));
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_blacklist', JSON.stringify(nextBl), now));
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.favKey, JSON.stringify(nextFavs), now));
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(cfg.queueKey, JSON.stringify(nextQueue), now));
          if (curTheme) {
            const curW = Math.max(1, Math.min(50, Number(weights[curTheme] ?? 10)));
            newWeight = Math.max(1, curW - 4);
            weights[curTheme] = newWeight;
            stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_theme_weights', JSON.stringify(weights), now));
          }
        }
        if (stmts.length) await env.DB.batch(stmts);
        if (action === 'dislike') {
          await advanceWallpaperKind(env, kindKey, ctx);
        }
        return ok({ action: finalAction, liked: likedNow, theme: curTheme, weight: newWeight, refreshed: action === 'dislike', ...(await getLikedFlags(env)) });
      }

      if (path === '/api/panel/wallpaper/prev') {
        const [pcHist, mobileHist] = await Promise.all([
          getHistory(env, 'bg_pc_history'),
          getHistory(env, 'bg_mobile_history'),
        ]);
        if (!pcHist.length && !mobileHist.length) {
          return fail('暂无上一张壁纸记录');
        }
        const now = Date.now();
        const stmts = [];
        if (pcHist.length) {
          const prevPc = pcHist[0];
          const restPc = pcHist.slice(1);
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_pc', prevPc, now));
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_pc_history', JSON.stringify(restPc), now));
        }
        if (mobileHist.length) {
          const prevMob = mobileHist[0];
          const restMob = mobileHist.slice(1);
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_mobile', prevMob, now));
          stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_mobile_history', JSON.stringify(restMob), now));
        }
        if (stmts.length) await env.DB.batch(stmts);
        return ok({ switched: true, ...(await getLikedFlags(env)) });
      }

      if (path === '/api/panel/wallpaper/config/get') {
        const [themes, categories, customPc, customMobile] = await Promise.all([
          getSetting(env, 'wp_themes'),
          getSetting(env, 'wp_categories'),
          getSetting(env, 'wp_custom_pc'),
          getSetting(env, 'wp_custom_mobile'),
        ]);
        return ok({
          themes: themes || '',
          categories: ['010', '100', '110', '111'].includes(categories) ? categories : '010',
          customPc: customPc || '',
          customMobile: customMobile || '',
        });
      }

      if (path === '/api/panel/wallpaper/config/save') {
        const themes = String(body.themes || '').trim().slice(0, 1000);
        const categories = ['010', '100', '110', '111'].includes(String(body.categories || '')) ? String(body.categories) : '010';
        const customPc = String(body.customPc || '').trim().slice(0, 500);
        const customMobile = String(body.customMobile || '').trim().slice(0, 500);
        if (customPc && !/^https?:\/\//i.test(customPc)) return fail('桌面壁纸外链必须以 http:// 或 https:// 开头');
        if (customMobile && !/^https?:\/\//i.test(customMobile)) return fail('手机壁纸外链必须以 http:// 或 https:// 开头');

        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_themes', themes, now),
          env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_categories', categories, now),
          env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_custom_pc', customPc, now),
          env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('wp_custom_mobile', customMobile, now),
        ]);
        if (body.refreshNow && !customPc && !customMobile) {
          await refreshWallpapers(env, ctx);
        }
        return ok();
      }

      if (path === '/api/panel/import') {
        const groupsIn = Array.isArray(body.groups) ? body.groups : [];
        if (!groupsIn.length) return fail('没有可导入的数据');
        const now = Date.now();
        const existingGroups = (await env.DB.prepare('SELECT id, title, sort FROM groups').all()).results || [];
        const groupMap = new Map(existingGroups.map((g) => [g.title, g.id]));
        let nextGroupSort = existingGroups.reduce((m, g) => Math.max(m, Number(g.sort || 0)), 0) + 1;

        const existingItems = (await env.DB.prepare('SELECT group_id, url FROM items').all()).results || [];
        const existingKeySet = new Set(existingItems.map((it) => `${it.group_id}|${it.url}`));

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
          const itemsIn = Array.isArray(g.items) ? g.items : [];
          let sortIdx = 1;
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
            let iconSrc = String((it.icon && it.icon.src) || '').trim();
            if (!iconSrc || iconSrc.includes('s2/favicons')) {
              try {
                const host = new URL(itemUrl).hostname;
                iconSrc = `/api/favicon?domain=${encodeURIComponent(host)}`;
              } catch (_) {}
            }
            insertStmts.push(
              env.DB.prepare(
                'INSERT INTO items (group_id, title, url, icon_type, icon_src, icon_text, icon_bg, open_method, sort, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
              ).bind(gid, title, itemUrl, 2, iconSrc, '', '', 2, sortIdx++, now)
            );
            addedItems++;
          }
        }
        if (insertStmts.length) {
          await env.DB.batch(insertStmts);
        }
        return ok({ addedGroups, addedItems, skippedItems });
      }

      return fail('Unknown endpoint', 404, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
