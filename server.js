'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT) || 3000;
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
const TURSO_DATABASE_URL = normalizeTursoUrl(process.env.TURSO_DATABASE_URL || '');
const TURSO_AUTH_TOKEN = (process.env.TURSO_AUTH_TOKEN || '').trim();
const OWNER_USERNAME = (process.env.OWNER_USERNAME || '').trim();
const OWNER_PASSWORD = String(process.env.OWNER_PASSWORD || '');
const ENV_NETMOZI_COOKIE = (process.env.NETMOZI_SERVICE_COOKIE || '').trim();
const ENV_APP_HEADER_NAME = (process.env.NETMOZI_APP_HEADER_NAME || '').trim();
const ENV_APP_HEADER_VALUE = (process.env.NETMOZI_APP_HEADER_VALUE || '').trim();
const NETMOZI_BASE_URL = (process.env.NETMOZI_BASE_URL || 'https://netmozi.com').replace(/\/+$/, '');
const TOKEN_TTL_MS = 180 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 256 * 1024;
const STORE_FILE = path.join(__dirname, 'data', 'store.json');

function normalizeTursoUrl(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  if (trimmed.startsWith('libsql://')) return 'https://' + trimmed.slice('libsql://'.length);
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) return trimmed;
  return `https://${trimmed}`;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = crypto.scryptSync(password, salt, 64);
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

function signToken(user) {
  const payloadObj = {
    uid: String(user.id),
    username: String(user.username),
    role: String(user.role || 'user'),
    exp: Date.now() + TOKEN_TTL_MS
  };
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || !data.uid || !data.exp || data.exp < Date.now()) return null;
    return {
      id: String(data.uid),
      username: String(data.username || ''),
      role: String(data.role || 'user')
    };
  } catch {
    return null;
  }
}

function encodeTursoArg(val) {
  if (val === null || val === undefined) return { type: 'null' };
  if (typeof val === 'boolean') return { type: 'integer', value: val ? '1' : '0' };
  if (typeof val === 'number') return { type: 'integer', value: String(Math.trunc(val)) };
  return { type: 'text', value: String(val) };
}

function parseTursoCell(cell) {
  if (!cell || cell.type === 'null') return null;
  if (cell.type === 'integer') return Number(cell.value);
  if (cell.type === 'float') return Number(cell.value);
  return cell.value ?? null;
}

async function createTursoStore() {
  const endpoint = `${TURSO_DATABASE_URL}/v2/pipeline`;

  async function exec(sql, args = []) {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${TURSO_AUTH_TOKEN}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        requests: [
          { type: 'execute', stmt: { sql, args: args.map(encodeTursoArg) } },
          { type: 'close' }
        ]
      })
    });
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error(`Turso HTTP ${resp.status}: ${text.slice(0, 200)}`);
    }
    const data = JSON.parse(text);
    const first = data?.results?.[0];
    if (!first) throw new Error('Empty Turso response');
    if (first.type === 'error') {
      throw new Error(first.error?.message || 'Turso SQL error');
    }
    const result = first.response?.result || {};
    const cols = (result.cols || []).map((c) => c.name);
    const rows = (result.rows || []).map((row) => {
      const obj = {};
      cols.forEach((name, idx) => {
        obj[name] = parseTursoCell(row[idx]);
      });
      return obj;
    });
    return {
      rows,
      lastInsertRowid: result.last_insert_rowid != null ? String(result.last_insert_rowid) : null
    };
  }

  await exec(`
    CREATE TABLE IF NOT EXISTS app_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      username_lower TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at INTEGER NOT NULL
    )
  `);

  try {
    await exec(`ALTER TABLE app_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'`);
  } catch {
    // Column already exists
  }

  await exec(`
    CREATE TABLE IF NOT EXISTS watch_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      movie_id TEXT NOT NULL,
      title TEXT NOT NULL,
      detail_url TEXT NOT NULL,
      poster_url TEXT NOT NULL DEFAULT '',
      year TEXT NOT NULL DEFAULT '',
      is_series INTEGER NOT NULL DEFAULT 0,
      season INTEGER NOT NULL DEFAULT 1,
      episode INTEGER NOT NULL DEFAULT 1,
      episode_label TEXT NOT NULL DEFAULT '',
      position_ms INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL,
      UNIQUE (user_id, movie_id)
    )
  `);

  await exec(`
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    )
  `);

  return {
    kind: 'turso',
    async ensureOwner(username, passwordHash) {
      const lower = username.toLowerCase();
      const existing = await exec(
        `SELECT id FROM app_users WHERE username_lower = ? LIMIT 1`,
        [lower]
      );
      if (existing.rows.length > 0) {
        await exec(
          `UPDATE app_users SET username = ?, password_hash = ?, role = 'owner' WHERE id = ?`,
          [username, passwordHash, Number(existing.rows[0].id)]
        );
        return { id: String(existing.rows[0].id), username, role: 'owner' };
      }
      const inserted = await exec(
        `INSERT INTO app_users (username, username_lower, password_hash, role, created_at)
         VALUES (?, ?, ?, 'owner', ?)`,
        [username, lower, passwordHash, Date.now()]
      );
      return { id: inserted.lastInsertRowid || '1', username, role: 'owner' };
    },
    async createUser(username, passwordHash) {
      const lower = username.toLowerCase();
      const existing = await exec(
        `SELECT id FROM app_users WHERE username_lower = ? LIMIT 1`,
        [lower]
      );
      if (existing.rows.length > 0) return null;
      const res = await exec(
        `INSERT INTO app_users (username, username_lower, password_hash, role, created_at)
         VALUES (?, ?, ?, 'user', ?)`,
        [username, lower, passwordHash, Date.now()]
      );
      return { id: String(res.lastInsertRowid), username, role: 'user' };
    },
    async findUserByUsername(username) {
      const res = await exec(
        `SELECT id, username, password_hash, role FROM app_users WHERE username_lower = ? LIMIT 1`,
        [username.toLowerCase()]
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        id: String(r.id),
        username: String(r.username),
        passwordHash: String(r.password_hash),
        role: String(r.role || 'user')
      };
    },
    async findUserById(id) {
      const res = await exec(
        `SELECT id, username, role FROM app_users WHERE id = ? LIMIT 1`,
        [Number(id)]
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        id: String(r.id),
        username: String(r.username),
        role: String(r.role || 'user')
      };
    },
    async countUsers() {
      const res = await exec(`SELECT COUNT(*) AS cnt FROM app_users`);
      return Number(res.rows[0]?.cnt || 0);
    },
    async listHistory(userId) {
      const res = await exec(
        `SELECT movie_id, title, detail_url, poster_url, year, is_series,
                season, episode, episode_label, position_ms, duration_ms, updated_at
         FROM watch_history
         WHERE user_id = ?
         ORDER BY updated_at DESC
         LIMIT 50`,
        [Number(userId)]
      );
      return res.rows.map(mapHistoryRow);
    },
    async upsertHistory(userId, item) {
      await exec(
        `INSERT INTO watch_history (
           user_id, movie_id, title, detail_url, poster_url, year,
           is_series, season, episode, episode_label, position_ms, duration_ms, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, movie_id) DO UPDATE SET
           title = excluded.title,
           detail_url = excluded.detail_url,
           poster_url = CASE WHEN excluded.poster_url <> '' THEN excluded.poster_url ELSE watch_history.poster_url END,
           year = CASE WHEN excluded.year <> '' THEN excluded.year ELSE watch_history.year END,
           is_series = excluded.is_series,
           season = excluded.season,
           episode = excluded.episode,
           episode_label = excluded.episode_label,
           position_ms = excluded.position_ms,
           duration_ms = excluded.duration_ms,
           updated_at = excluded.updated_at`,
        [
          Number(userId),
          item.movieId,
          item.title,
          item.detailUrl,
          item.posterUrl,
          item.year,
          item.isSeries ? 1 : 0,
          item.season,
          item.episode,
          item.episodeLabel,
          item.positionMs,
          item.durationMs,
          item.updatedAt
        ]
      );
      return item;
    },
    async deleteHistory(userId, movieId) {
      await exec(
        `DELETE FROM watch_history WHERE user_id = ? AND movie_id = ?`,
        [Number(userId), movieId]
      );
    },
    async getSetting(key) {
      const res = await exec(
        `SELECT value, updated_at FROM app_settings WHERE key = ? LIMIT 1`,
        [key]
      );
      if (res.rows.length === 0) return null;
      return {
        value: String(res.rows[0].value || ''),
        updatedAt: Number(res.rows[0].updated_at || 0)
      };
    },
    async setSetting(key, value) {
      const now = Date.now();
      if (!value) {
        await exec(`DELETE FROM app_settings WHERE key = ?`, [key]);
        return;
      }
      await exec(
        `INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        [key, String(value), now]
      );
    }
  };
}

function mapHistoryRow(r) {
  return {
    movieId: String(r.movie_id),
    title: String(r.title),
    detailUrl: String(r.detail_url),
    posterUrl: String(r.poster_url || ''),
    year: String(r.year || ''),
    isSeries: Boolean(Number(r.is_series || 0)),
    season: Number(r.season || 1),
    episode: Number(r.episode || 1),
    episodeLabel: String(r.episode_label || ''),
    positionMs: Number(r.position_ms || 0),
    durationMs: Number(r.duration_ms || 0),
    updatedAt: Number(r.updated_at || Date.now())
  };
}

function createFileStore() {
  const dir = path.dirname(STORE_FILE);
  fs.mkdirSync(dir, { recursive: true });
  let state = { nextUserId: 1, users: [], history: {}, settings: {} };
  if (fs.existsSync(STORE_FILE)) {
    try {
      state = { ...state, ...JSON.parse(fs.readFileSync(STORE_FILE, 'utf8')) };
    } catch {
      state = { nextUserId: 1, users: [], history: {}, settings: {} };
    }
  }

  function persist() {
    fs.writeFileSync(STORE_FILE, JSON.stringify(state, null, 2));
  }

  return {
    kind: 'file',
    async ensureOwner(username, passwordHash) {
      const lower = username.toLowerCase();
      const idx = state.users.findIndex((u) => u.usernameLower === lower);
      if (idx >= 0) {
        state.users[idx].username = username;
        state.users[idx].passwordHash = passwordHash;
        state.users[idx].role = 'owner';
        persist();
        return { id: state.users[idx].id, username, role: 'owner' };
      }
      const id = String(state.nextUserId++);
      state.users.push({
        id,
        username,
        usernameLower: lower,
        passwordHash,
        role: 'owner',
        createdAt: Date.now()
      });
      persist();
      return { id, username, role: 'owner' };
    },
    async createUser(username, passwordHash) {
      const lower = username.toLowerCase();
      if (state.users.some((u) => u.usernameLower === lower)) return null;
      const id = String(state.nextUserId++);
      state.users.push({
        id,
        username,
        usernameLower: lower,
        passwordHash,
        role: 'user',
        createdAt: Date.now()
      });
      persist();
      return { id, username, role: 'user' };
    },
    async findUserByUsername(username) {
      const lower = username.toLowerCase();
      const u = state.users.find((x) => x.usernameLower === lower);
      return u ? { id: u.id, username: u.username, passwordHash: u.passwordHash, role: u.role || 'user' } : null;
    },
    async findUserById(id) {
      const u = state.users.find((x) => x.id === String(id));
      return u ? { id: u.id, username: u.username, role: u.role || 'user' } : null;
    },
    async countUsers() {
      return state.users.length;
    },
    async listHistory(userId) {
      const list = Array.isArray(state.history[userId]) ? state.history[userId] : [];
      return [...list].sort((a, b) => b.updatedAt - a.updatedAt).slice(0, 50);
    },
    async upsertHistory(userId, item) {
      const list = Array.isArray(state.history[userId]) ? state.history[userId] : [];
      const idx = list.findIndex((x) => x.movieId === item.movieId);
      const prev = idx >= 0 ? list[idx] : null;
      const merged = {
        ...item,
        posterUrl: item.posterUrl || prev?.posterUrl || '',
        year: item.year || prev?.year || ''
      };
      if (idx >= 0) list[idx] = merged;
      else list.push(merged);
      state.history[userId] = list
        .sort((a, b) => b.updatedAt - a.updatedAt)
        .slice(0, 100);
      persist();
      return merged;
    },
    async deleteHistory(userId, movieId) {
      const list = Array.isArray(state.history[userId]) ? state.history[userId] : [];
      state.history[userId] = list.filter((x) => x.movieId !== movieId);
      persist();
    },
    async getSetting(key) {
      return state.settings?.[key] || null;
    },
    async setSetting(key, value) {
      if (!state.settings) state.settings = {};
      if (!value) {
        delete state.settings[key];
      } else {
        state.settings[key] = { value: String(value), updatedAt: Date.now() };
      }
      persist();
    }
  };
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('Body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getBearerUser(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  return verifyToken(auth.slice(7).trim());
}

async function requireOwner(req, store) {
  const tokenUser = getBearerUser(req);
  if (!tokenUser || tokenUser.role !== 'owner') return null;
  const dbUser = await store.findUserById(tokenUser.id);
  if (!dbUser || dbUser.role !== 'owner') return null;
  return dbUser;
}

async function resolveServiceLinkConfig(store) {
  const dbCookie = await store.getSetting('netmozi_service_cookie');
  const dbHeaderName = await store.getSetting('netmozi_app_header_name');
  const dbHeaderVal = await store.getSetting('netmozi_app_header_value');
  const cookie = dbCookie?.value || ENV_NETMOZI_COOKIE;
  const headerName = dbHeaderName?.value || ENV_APP_HEADER_NAME;
  const headerValue = dbHeaderVal?.value || ENV_APP_HEADER_VALUE;
  const updatedAt = Math.max(dbCookie?.updatedAt || 0, dbHeaderVal?.updatedAt || 0);
  return {
    cookie,
    headerName,
    headerValue,
    updatedAt,
    configured: Boolean(cookie || (headerName && headerValue))
  };
}

async function handleNetMoziLoadLinks(body, store) {
  const cfg = await resolveServiceLinkConfig(store);
  if (!cfg.configured) {
    return { configured: false };
  }
  const movieId = String(body.movieId || '').trim();
  const detailUrl = String(body.detailUrl || '').trim();
  if (!movieId) {
    return { configured: true, ok: false, error: 'Hiányzó film azonosító.' };
  }

  let endpoint = String(body.endpointUrl || '').trim();
  if (!endpoint || !endpoint.startsWith(NETMOZI_BASE_URL)) {
    const csrf = String(body.csrf || '');
    endpoint = `${NETMOZI_BASE_URL}/details/loadLinks/${encodeURIComponent(movieId)}${csrf}`;
  }

  const form = new URLSearchParams();
  form.set('season', String(body.season ?? '-1'));
  form.set('episode', String(body.episode ?? '-1'));
  if (body.token) form.set('token', String(body.token));

  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    'Accept': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    'Referer': detailUrl.startsWith(NETMOZI_BASE_URL) ? detailUrl : `${NETMOZI_BASE_URL}/`,
    'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36'
  };
  if (cfg.cookie) headers['Cookie'] = cfg.cookie;
  if (cfg.headerName && cfg.headerValue) headers[cfg.headerName] = cfg.headerValue;

  const resp = await fetch(endpoint, { method: 'POST', headers, body: form.toString() });
  const text = await resp.text();
  try {
    const payload = JSON.parse(text);
    const unlocked = payload.success === 1 && payload.captcha !== 1;
    return { configured: true, ok: unlocked, payload };
  } catch {
    return { configured: true, ok: false, status: resp.status };
  }
}

async function start() {
  const useTurso = Boolean(TURSO_DATABASE_URL && TURSO_AUTH_TOKEN);
  const store = useTurso ? await createTursoStore() : createFileStore();

  if (OWNER_USERNAME && OWNER_PASSWORD) {
    await store.ensureOwner(OWNER_USERNAME, hashPassword(OWNER_PASSWORD));
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        sendJson(res, 204, {});
        return;
      }

      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        const cfg = await resolveServiceLinkConfig(store);
        sendJson(res, 200, {
          ok: true,
          storage: store.kind,
          serviceLinksConfigured: cfg.configured
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');

        if (!/^[a-zA-Z0-9_.\-áéíóöőúüűÁÉÍÓÖŐÚÜŰ ]{3,32}$/.test(username)) {
          sendJson(res, 400, { error: 'A felhasználónév 3–32 karakter legyen.' });
          return;
        }
        const reserved = new Set(['owner', 'admin', 'root', 'system', OWNER_USERNAME.toLowerCase()].filter(Boolean));
        if (reserved.has(username.toLowerCase())) {
          sendJson(res, 409, { error: 'Ez a felhasználónév foglalt.' });
          return;
        }
        if (password.length < 4 || password.length > 128) {
          sendJson(res, 400, { error: 'A jelszó legalább 4 karakter legyen.' });
          return;
        }

        const user = await store.createUser(username, hashPassword(password));
        if (!user) {
          sendJson(res, 409, { error: 'Ez a felhasználónév már foglalt.' });
          return;
        }
        sendJson(res, 201, { token: signToken(user), user });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');

        const found = await store.findUserByUsername(username);
        if (!found || !verifyPassword(password, found.passwordHash)) {
          sendJson(res, 401, { error: 'Hibás felhasználónév vagy jelszó.' });
          return;
        }
        const user = { id: found.id, username: found.username, role: found.role || 'user' };
        sendJson(res, 200, { token: signToken(user), user });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/auth/me') {
        const tokenUser = getBearerUser(req);
        if (!tokenUser) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const dbUser = await store.findUserById(tokenUser.id);
        if (!dbUser) {
          sendJson(res, 401, { error: 'A fiók nem található.' });
          return;
        }
        sendJson(res, 200, { user: dbUser });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/history') {
        const user = getBearerUser(req);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const items = await store.listHistory(user.id);
        sendJson(res, 200, { items });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/history') {
        const user = getBearerUser(req);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const body = await readJsonBody(req);
        const movieId = String(body.movieId || '').trim();
        const title = String(body.title || '').trim();
        const detailUrl = String(body.detailUrl || '').trim();
        if (!movieId || !title || !detailUrl) {
          sendJson(res, 400, { error: 'Hiányzó film adatok.' });
          return;
        }
        const item = await store.upsertHistory(user.id, {
          movieId,
          title,
          detailUrl,
          posterUrl: String(body.posterUrl || ''),
          year: String(body.year || ''),
          isSeries: Boolean(body.isSeries),
          season: Math.max(1, Number(body.season || 1)),
          episode: Math.max(1, Number(body.episode || 1)),
          episodeLabel: String(body.episodeLabel || ''),
          positionMs: Math.max(0, Math.floor(Number(body.positionMs || 0))),
          durationMs: Math.max(0, Math.floor(Number(body.durationMs || 0))),
          updatedAt: Number(body.updatedAt || Date.now())
        });
        sendJson(res, 200, { ok: true, item });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/history/')) {
        const user = getBearerUser(req);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const movieId = decodeURIComponent(pathname.slice('/api/history/'.length)).trim();
        if (movieId) {
          await store.deleteHistory(user.id, movieId);
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/owner/status') {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók férhet hozzá.' });
          return;
        }
        const cfg = await resolveServiceLinkConfig(store);
        const userCount = await store.countUsers();
        sendJson(res, 200, {
          storage: store.kind,
          userCount,
          serviceLinksConfigured: cfg.configured,
          cookieConfigured: Boolean(cfg.cookie),
          headerConfigured: Boolean(cfg.headerName && cfg.headerValue),
          updatedAt: cfg.updatedAt
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/owner/netmozi-session') {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók módosíthatja.' });
          return;
        }
        const body = await readJsonBody(req);
        if (typeof body.cookie === 'string') {
          await store.setSetting('netmozi_service_cookie', body.cookie.trim());
        }
        if (typeof body.headerName === 'string' && typeof body.headerValue === 'string') {
          await store.setSetting('netmozi_app_header_name', body.headerName.trim());
          await store.setSetting('netmozi_app_header_value', body.headerValue.trim());
        }
        const cfg = await resolveServiceLinkConfig(store);
        sendJson(res, 200, { ok: true, serviceLinksConfigured: cfg.configured });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/owner/netmozi-session') {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók módosíthatja.' });
          return;
        }
        await store.setSetting('netmozi_service_cookie', '');
        await store.setSetting('netmozi_app_header_name', '');
        await store.setSetting('netmozi_app_header_value', '');
        sendJson(res, 200, { ok: true, serviceLinksConfigured: false });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/netmozi/service-session') {
        const cfg = await resolveServiceLinkConfig(store);
        if (!cfg.configured) {
          sendJson(res, 200, { configured: false });
          return;
        }
        sendJson(res, 200, {
          configured: true,
          cookie: cfg.cookie,
          headerName: cfg.headerName,
          headerValue: cfg.headerValue,
          updatedAt: cfg.updatedAt
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/netmozi/load-links') {
        const body = await readJsonBody(req);
        const result = await handleNetMoziLoadLinks(body, store);
        sendJson(res, 200, result);
        return;
      }

      sendJson(res, 404, { error: 'Ismeretlen végpont.' });
    } catch (err) {
      sendJson(res, 500, { error: err?.message || 'Szerverhiba' });
    }
  });

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`NetMozi App Server listening on port ${PORT} (storage=${store.kind})`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
