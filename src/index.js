const ANIME_THEMES = [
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

let schemaReady = false;
let refreshInFlight = null;
const WALLPAPER_TTL_MS = 3600 * 1000;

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

async function pickWallhaven(params, minBytes = 0, excludeUrl = '') {
  const sample = [...ANIME_THEMES].sort(() => Math.random() - 0.5).slice(0, 4);
  for (const theme of [...sample, null]) {
    const q = new URLSearchParams(params);
    if (theme) q.set('q', theme);
    try {
      const res = await fetch(`https://wallhaven.cc/api/v1/search?${q.toString()}`, {
        headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' },
      });
      if (!res.ok) continue;
      const body = await res.json();
      const items = Array.isArray(body.data) ? body.data : [];
      let valid = items.filter((it) => it.path && (it.file_size || 0) >= minBytes);
      if (!valid.length) valid = items.filter((it) => it.path);
      if (valid.length) {
        const avgFav = valid.reduce((sum, it) => sum + (it.favorites || 0), 0) / valid.length;
        let pool = valid.filter((it) => (it.favorites || 0) > avgFav);
        if (!pool.length) pool = valid.filter((it) => (it.favorites || 0) >= avgFav);
        const fresh = excludeUrl ? pool.filter((it) => it.path !== excludeUrl) : pool;
        const finalPool = fresh.length ? fresh : pool;
        return finalPool[Math.floor(Math.random() * finalPool.length)].path;
      }
    } catch (_) {}
  }
  return null;
}

async function pickBest(baseParams, primaryAtleast, fallbackAtleast, minBytes, excludeUrl = '') {
  const primary = await pickWallhaven({ ...baseParams, atleast: primaryAtleast }, minBytes, excludeUrl);
  if (primary) return primary;
  return pickWallhaven({ ...baseParams, atleast: fallbackAtleast }, minBytes, excludeUrl);
}

async function refreshWallpapers(env) {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    await ensureSchema(env);
    const [curPc, curMobile] = await Promise.all([
      getSetting(env, 'bg_pc'),
      getSetting(env, 'bg_mobile'),
    ]);
    const now = Date.now();
    const pcUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '16x9,16x10' }, '3840x2160', '2560x1440', 800 * 1024, curPc);
    const mobileUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '9x16,10x16' }, '1440x2560', '1080x1920', 400 * 1024, curMobile);
    const stmts = [];
    if (pcUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_pc', pcUrl, now));
    }
    if (mobileUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_mobile', mobileUrl, now));
    }
    if (stmts.length) await env.DB.batch(stmts);
  })().finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshWallpapers(env));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/config') {
      await ensureSchema(env);
      const initialized = await isInitialized(env);
      return ok({ brandName: env.BRAND_NAME || 'AnimeNav', initialized });
    }

    if (path === '/api/wallpaper') {
      await ensureSchema(env);
      const kind = url.searchParams.get('type') === 'mobile' ? 'bg_mobile' : 'bg_pc';
      let row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      if (!row || !row.value) {
        await refreshWallpapers(env);
        row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      } else if (Date.now() - Number(row.updated_at || 0) > WALLPAPER_TTL_MS) {
        ctx.waitUntil(refreshWallpapers(env));
      }
      let target = row && row.value;
      if (!target) return new Response('No wallpaper available', { status: 502 });

      const etag = `"${kind}-${row.updated_at || 0}"`;
      if (request.headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            'ETag': etag,
            'Cache-Control': 'no-cache',
          },
        });
      }

      let imgRes = await fetch(target, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
      if (!imgRes.ok) {
        await refreshWallpapers(env);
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
          'Cache-Control': 'no-cache',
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
          return ok({ list: [`https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(host)}`] });
        } catch (_) {
          return ok({ list: [] });
        }
      }

      if (path === '/api/panel/itemIcon/downloadFavicon') {
        return ok({ iconUrl: String(body.url || '') });
      }

      if (path === '/api/panel/wallpaper/refresh') {
        await refreshWallpapers(env);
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
            if (!iconSrc) {
              try {
                const host = new URL(itemUrl).hostname;
                iconSrc = `https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(host)}`;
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
const ANIME_THEMES = [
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

let schemaReady = false;
let refreshInFlight = null;
const WALLPAPER_TTL_MS = 3600 * 1000;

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

async function pickWallhaven(params, minBytes = 0, excludeUrl = '') {
  const sample = [...ANIME_THEMES].sort(() => Math.random() - 0.5).slice(0, 4);
  for (const theme of [...sample, null]) {
    const q = new URLSearchParams(params);
    if (theme) q.set('q', theme);
    try {
      const res = await fetch(`https://wallhaven.cc/api/v1/search?${q.toString()}`, {
        headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' },
      });
      if (!res.ok) continue;
      const body = await res.json();
      const items = Array.isArray(body.data) ? body.data : [];
      let valid = items.filter((it) => it.path && (it.file_size || 0) >= minBytes);
      if (!valid.length) valid = items.filter((it) => it.path);
      if (valid.length) {
        const avgFav = valid.reduce((sum, it) => sum + (it.favorites || 0), 0) / valid.length;
        let pool = valid.filter((it) => (it.favorites || 0) > avgFav);
        if (!pool.length) pool = valid.filter((it) => (it.favorites || 0) >= avgFav);
        const fresh = excludeUrl ? pool.filter((it) => it.path !== excludeUrl) : pool;
        const finalPool = fresh.length ? fresh : pool;
        return finalPool[Math.floor(Math.random() * finalPool.length)].path;
      }
    } catch (_) {}
  }
  return null;
}

async function pickBest(baseParams, primaryAtleast, fallbackAtleast, minBytes, excludeUrl = '') {
  const primary = await pickWallhaven({ ...baseParams, atleast: primaryAtleast }, minBytes, excludeUrl);
  if (primary) return primary;
  return pickWallhaven({ ...baseParams, atleast: fallbackAtleast }, minBytes, excludeUrl);
}

async function refreshWallpapers(env) {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    await ensureSchema(env);
    const [curPc, curMobile] = await Promise.all([
      getSetting(env, 'bg_pc'),
      getSetting(env, 'bg_mobile'),
    ]);
    const now = Date.now();
    const pcUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '16x9,16x10' }, '3840x2160', '2560x1440', 800 * 1024, curPc);
    const mobileUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '9x16,10x16' }, '1440x2560', '1080x1920', 400 * 1024, curMobile);
    const stmts = [];
    if (pcUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_pc', pcUrl, now));
    }
    if (mobileUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_mobile', mobileUrl, now));
    }
    if (stmts.length) await env.DB.batch(stmts);
  })().finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshWallpapers(env));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/config') {
      await ensureSchema(env);
      const initialized = await isInitialized(env);
      return ok({ brandName: env.BRAND_NAME || 'AnimeNav', initialized });
    }

    if (path === '/api/wallpaper') {
      await ensureSchema(env);
      const kind = url.searchParams.get('type') === 'mobile' ? 'bg_mobile' : 'bg_pc';
      let row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      if (!row || !row.value) {
        await refreshWallpapers(env);
        row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      } else if (Date.now() - Number(row.updated_at || 0) > WALLPAPER_TTL_MS) {
        ctx.waitUntil(refreshWallpapers(env));
      }
      let target = row && row.value;
      if (!target) return new Response('No wallpaper available', { status: 502 });

      const etag = `"${kind}-${row.updated_at || 0}"`;
      if (request.headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            'ETag': etag,
            'Cache-Control': 'no-cache',
          },
        });
      }

      let imgRes = await fetch(target, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
      if (!imgRes.ok) {
        await refreshWallpapers(env);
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
          'Cache-Control': 'no-cache',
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
          return ok({ list: [`https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(host)}`] });
        } catch (_) {
          return ok({ list: [] });
        }
      }

      if (path === '/api/panel/itemIcon/downloadFavicon') {
        return ok({ iconUrl: String(body.url || '') });
      }

      if (path === '/api/panel/wallpaper/refresh') {
        await refreshWallpapers(env);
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
            if (!iconSrc) {
              try {
                const host = new URL(itemUrl).hostname;
                iconSrc = `https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(host)}`;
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
const ANIME_THEMES = [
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

let schemaReady = false;
let refreshInFlight = null;
const WALLPAPER_TTL_MS = 3600 * 1000;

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

async function pickWallhaven(params, minBytes = 0, excludeUrl = '') {
  const sample = [...ANIME_THEMES].sort(() => Math.random() - 0.5).slice(0, 4);
  for (const theme of [...sample, null]) {
    const q = new URLSearchParams(params);
    if (theme) q.set('q', theme);
    try {
      const res = await fetch(`https://wallhaven.cc/api/v1/search?${q.toString()}`, {
        headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' },
      });
      if (!res.ok) continue;
      const body = await res.json();
      const items = Array.isArray(body.data) ? body.data : [];
      let valid = items.filter((it) => it.path && (it.file_size || 0) >= minBytes);
      if (!valid.length) valid = items.filter((it) => it.path);
      if (valid.length) {
        const avgFav = valid.reduce((sum, it) => sum + (it.favorites || 0), 0) / valid.length;
        let pool = valid.filter((it) => (it.favorites || 0) > avgFav);
        if (!pool.length) pool = valid.filter((it) => (it.favorites || 0) >= avgFav);
        const fresh = excludeUrl ? pool.filter((it) => it.path !== excludeUrl) : pool;
        const finalPool = fresh.length ? fresh : pool;
        return finalPool[Math.floor(Math.random() * finalPool.length)].path;
      }
    } catch (_) {}
  }
  return null;
}

async function pickBest(baseParams, primaryAtleast, fallbackAtleast, minBytes, excludeUrl = '') {
  const primary = await pickWallhaven({ ...baseParams, atleast: primaryAtleast }, minBytes, excludeUrl);
  if (primary) return primary;
  return pickWallhaven({ ...baseParams, atleast: fallbackAtleast }, minBytes, excludeUrl);
}

async function refreshWallpapers(env) {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    await ensureSchema(env);
    const [curPc, curMobile] = await Promise.all([
      getSetting(env, 'bg_pc'),
      getSetting(env, 'bg_mobile'),
    ]);
    const now = Date.now();
    const pcUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '16x9,16x10' }, '3840x2160', '2560x1440', 800 * 1024, curPc);
    const mobileUrl = await pickBest({ categories: '010', purity: '100', sorting: 'favorites', order: 'desc', ratios: '9x16,10x16' }, '1440x2560', '1080x1920', 400 * 1024, curMobile);
    const stmts = [];
    if (pcUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_pc', pcUrl, now));
    }
    if (mobileUrl) {
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind('bg_mobile', mobileUrl, now));
    }
    if (stmts.length) await env.DB.batch(stmts);
  })().finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshWallpapers(env));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/config') {
      await ensureSchema(env);
      const initialized = await isInitialized(env);
      return ok({ brandName: env.BRAND_NAME || 'AnimeNav', initialized });
    }

    if (path === '/api/wallpaper') {
      await ensureSchema(env);
      const kind = url.searchParams.get('type') === 'mobile' ? 'bg_mobile' : 'bg_pc';
      let row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      if (!row || !row.value) {
        await refreshWallpapers(env);
        row = await env.DB.prepare('SELECT value, updated_at FROM settings WHERE key = ?').bind(kind).first();
      } else if (Date.now() - Number(row.updated_at || 0) > WALLPAPER_TTL_MS) {
        ctx.waitUntil(refreshWallpapers(env));
      }
      let target = row && row.value;
      if (!target) return new Response('No wallpaper available', { status: 502 });

      const etag = `"${kind}-${row.updated_at || 0}"`;
      if (request.headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            'ETag': etag,
            'Cache-Control': 'no-cache',
          },
        });
      }

      let imgRes = await fetch(target, { headers: { 'User-Agent': 'Mozilla/5.0 anime-nav-cf/1.0' } });
      if (!imgRes.ok) {
        await refreshWallpapers(env);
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
          'Cache-Control': 'no-cache',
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
          return ok({ list: [`https://www.google.com/s2/favicons?sz=64&domain=${encodeURIComponent(host)}`] });
        } catch (_) {
          return ok({ list: [] });
        }
      }

      if (path === '/api/panel/itemIcon/downloadFavicon') {
        return ok({ iconUrl: String(body.url || '') });
      }

      if (path === '/api/panel/wallpaper/refresh') {
        await refreshWallpapers(env);
        return ok();
      }

      return fail('Unknown endpoint', 404, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
