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

function signToken(user, sessionId = '') {
  const payloadObj = {
    uid: String(user.id),
    username: String(user.username),
    role: String(user.role || 'user'),
    sid: String(sessionId || ''),
    iat: Date.now()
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
    if (!data || !data.uid) return null;
    return {
      id: String(data.uid),
      username: String(data.username || ''),
      role: String(data.role || 'user'),
      sid: String(data.sid || '')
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
      last_ip TEXT NOT NULL DEFAULT '',
      country TEXT NOT NULL DEFAULT '',
      country_code TEXT NOT NULL DEFAULT '',
      region TEXT NOT NULL DEFAULT '',
      city TEXT NOT NULL DEFAULT '',
      location_label TEXT NOT NULL DEFAULT '',
      last_seen_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    )
  `);

  for (const alterSql of [
    `ALTER TABLE app_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'`,
    `ALTER TABLE app_users ADD COLUMN last_ip TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN country TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN country_code TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN region TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN city TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN location_label TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE app_users ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0`
  ]) {
    try {
      await exec(alterSql);
    } catch {
      // Column already exists
    }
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

  await exec(`
    CREATE TABLE IF NOT EXISTS watchlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      movie_id TEXT NOT NULL,
      title TEXT NOT NULL,
      detail_url TEXT NOT NULL,
      poster_url TEXT NOT NULL DEFAULT '',
      year TEXT NOT NULL DEFAULT '',
      rating TEXT NOT NULL DEFAULT '',
      is_series INTEGER NOT NULL DEFAULT 0,
      added_at INTEGER NOT NULL,
      UNIQUE (user_id, movie_id)
    )
  `);

  await exec(`
    CREATE TABLE IF NOT EXISTS tv_login_codes (
      code TEXT PRIMARY KEY,
      user_id INTEGER,
      status TEXT NOT NULL DEFAULT 'pending',
      device_name TEXT NOT NULL DEFAULT '',
      is_tv INTEGER NOT NULL DEFAULT 1,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    )
  `);

  for (const alterSql of [
    `ALTER TABLE tv_login_codes ADD COLUMN device_name TEXT NOT NULL DEFAULT ''`,
    `ALTER TABLE tv_login_codes ADD COLUMN is_tv INTEGER NOT NULL DEFAULT 1`
  ]) {
    try {
      await exec(alterSql);
    } catch {
      // Column already exists
    }
  }

  await exec(`
    CREATE TABLE IF NOT EXISTS device_sessions (
      session_id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      device_name TEXT NOT NULL DEFAULT '',
      is_tv INTEGER NOT NULL DEFAULT 0,
      ip TEXT NOT NULL DEFAULT '',
      location TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0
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
      const now = Date.now();
      const inserted = await exec(
        `INSERT INTO app_users (username, username_lower, password_hash, role, last_seen_at, created_at)
         VALUES (?, ?, ?, 'owner', ?, ?)`,
        [username, lower, passwordHash, now, now]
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
      const now = Date.now();
      const res = await exec(
        `INSERT INTO app_users (username, username_lower, password_hash, role, last_seen_at, created_at)
         VALUES (?, ?, ?, 'user', ?, ?)`,
        [username, lower, passwordHash, now, now]
      );
      return { id: String(res.lastInsertRowid), username, role: 'user' };
    },
    async findUserByUsername(username) {
      const res = await exec(
        `SELECT id, username, password_hash, role, last_ip, location_label FROM app_users WHERE username_lower = ? LIMIT 1`,
        [username.toLowerCase()]
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        id: String(r.id),
        username: String(r.username),
        passwordHash: String(r.password_hash),
        role: String(r.role || 'user'),
        lastIp: String(r.last_ip || ''),
        location: String(r.location_label || '')
      };
    },
    async findUserById(id) {
      const res = await exec(
        `SELECT id, username, role, last_ip, location_label FROM app_users WHERE id = ? LIMIT 1`,
        [Number(id)]
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        id: String(r.id),
        username: String(r.username),
        role: String(r.role || 'user'),
        lastIp: String(r.last_ip || ''),
        location: String(r.location_label || '')
      };
    },
    async countUsers() {
      const res = await exec(`SELECT COUNT(*) AS cnt FROM app_users`);
      return Number(res.rows[0]?.cnt || 0);
    },
    async updateUserSeen(userId, ip, timestamp) {
      if (ip) {
        await exec(
          `UPDATE app_users SET last_ip = ?, last_seen_at = ? WHERE id = ?`,
          [ip, timestamp, Number(userId)]
        );
      } else {
        await exec(
          `UPDATE app_users SET last_seen_at = ? WHERE id = ?`,
          [timestamp, Number(userId)]
        );
      }
    },
    async updateUserLocation(userId, ip, geo) {
      await exec(
        `UPDATE app_users
         SET last_ip = CASE WHEN ? <> '' THEN ? ELSE last_ip END,
             country = ?,
             country_code = ?,
             region = ?,
             city = ?,
             location_label = ?
         WHERE id = ?`,
        [
          ip || '',
          ip || '',
          geo.country || '',
          geo.countryCode || '',
          geo.region || '',
          geo.city || '',
          geo.location || '',
          Number(userId)
        ]
      );
    },
    async listUsers() {
      const res = await exec(
        `SELECT id, username, role, last_ip, country, country_code, region, city, location_label, last_seen_at, created_at
         FROM app_users
         ORDER BY CASE WHEN role = 'owner' THEN 0 ELSE 1 END ASC, last_seen_at DESC, created_at DESC`
      );
      return res.rows.map((r) => ({
        id: String(r.id),
        username: String(r.username),
        role: String(r.role || 'user'),
        ip: String(r.last_ip || ''),
        country: String(r.country || ''),
        countryCode: String(r.country_code || ''),
        region: String(r.region || ''),
        city: String(r.city || ''),
        location: String(r.location_label || ''),
        lastSeenAt: Number(r.last_seen_at || 0),
        createdAt: Number(r.created_at || 0)
      }));
    },
    async deleteUser(userId) {
      await exec(`DELETE FROM watch_history WHERE user_id = ?`, [Number(userId)]);
      await exec(`DELETE FROM watchlist WHERE user_id = ?`, [Number(userId)]);
      await exec(`DELETE FROM tv_login_codes WHERE user_id = ?`, [Number(userId)]);
      await exec(`DELETE FROM device_sessions WHERE user_id = ?`, [Number(userId)]);
      await exec(`DELETE FROM app_users WHERE id = ? AND role <> 'owner'`, [Number(userId)]);
    },
    async listWatchlist(userId) {
      const res = await exec(
        `SELECT movie_id, title, detail_url, poster_url, year, rating, is_series, added_at
         FROM watchlist
         WHERE user_id = ?
         ORDER BY added_at DESC
         LIMIT 100`,
        [Number(userId)]
      );
      return res.rows.map((r) => ({
        movieId: String(r.movie_id),
        title: String(r.title),
        detailUrl: String(r.detail_url),
        posterUrl: String(r.poster_url || ''),
        year: String(r.year || ''),
        rating: String(r.rating || ''),
        isSeries: Boolean(Number(r.is_series || 0)),
        addedAt: Number(r.added_at || Date.now())
      }));
    },
    async upsertWatchlist(userId, item) {
      await exec(
        `INSERT INTO watchlist (user_id, movie_id, title, detail_url, poster_url, year, rating, is_series, added_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, movie_id) DO UPDATE SET
           title = excluded.title,
           detail_url = excluded.detail_url,
           poster_url = CASE WHEN excluded.poster_url <> '' THEN excluded.poster_url ELSE watchlist.poster_url END,
           year = CASE WHEN excluded.year <> '' THEN excluded.year ELSE watchlist.year END,
           rating = CASE WHEN excluded.rating <> '' THEN excluded.rating ELSE watchlist.rating END,
           is_series = excluded.is_series,
           added_at = excluded.added_at`,
        [
          Number(userId),
          item.movieId,
          item.title,
          item.detailUrl,
          item.posterUrl || '',
          item.year || '',
          item.rating || '',
          item.isSeries ? 1 : 0,
          item.addedAt || Date.now()
        ]
      );
      return item;
    },
    async deleteWatchlist(userId, movieId) {
      await exec(`DELETE FROM watchlist WHERE user_id = ? AND movie_id = ?`, [Number(userId), movieId]);
    },
    async createTvCode(deviceName = 'Android TV', isTv = true) {
      const now = Date.now();
      await exec(`DELETE FROM tv_login_codes WHERE expires_at < ?`, [now]);
      for (let i = 0; i < 8; i++) {
        const code = String(crypto.randomInt(100000, 1000000));
        try {
          const expiresAt = now + 10 * 60 * 1000;
          await exec(
            `INSERT INTO tv_login_codes (code, user_id, status, device_name, is_tv, expires_at, created_at)
             VALUES (?, NULL, 'pending', ?, ?, ?, ?)`,
            [code, String(deviceName || 'Android TV'), isTv ? 1 : 0, expiresAt, now]
          );
          return { code, expiresAt };
        } catch {
          // Collision retry
        }
      }
      throw new Error('Nem sikerült TV-kódot generálni.');
    },
    async authorizeTvCode(code, userId) {
      const now = Date.now();
      const res = await exec(
        `SELECT code, expires_at FROM tv_login_codes WHERE code = ? LIMIT 1`,
        [code]
      );
      if (res.rows.length === 0) return { ok: false, reason: 'not_found' };
      if (Number(res.rows[0].expires_at || 0) < now) {
        await exec(`DELETE FROM tv_login_codes WHERE code = ?`, [code]);
        return { ok: false, reason: 'expired' };
      }
      await exec(
        `UPDATE tv_login_codes SET user_id = ?, status = 'authorized' WHERE code = ?`,
        [Number(userId), code]
      );
      return { ok: true };
    },
    async pollTvCode(code) {
      const now = Date.now();
      const res = await exec(
        `SELECT code, user_id, status, device_name, is_tv, expires_at FROM tv_login_codes WHERE code = ? LIMIT 1`,
        [code]
      );
      if (res.rows.length === 0) return { status: 'expired' };
      const row = res.rows[0];
      const expiresAt = Number(row.expires_at || 0);
      if (expiresAt < now) {
        await exec(`DELETE FROM tv_login_codes WHERE code = ?`, [code]);
        return { status: 'expired' };
      }
      if (String(row.status) === 'authorized' && row.user_id != null) {
        const uid = String(row.user_id);
        const deviceName = String(row.device_name || 'Android TV');
        const isTv = Boolean(Number(row.is_tv ?? 1));
        await exec(`DELETE FROM tv_login_codes WHERE code = ?`, [code]);
        return { status: 'authorized', userId: uid, deviceName, isTv };
      }
      return { status: 'pending', expiresAt };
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
    async clearHistory(userId) {
      await exec(`DELETE FROM watch_history WHERE user_id = ?`, [Number(userId)]);
    },
    async createDeviceSession(userId, deviceName, isTv, ip = '', location = '') {
      const sid = crypto.randomBytes(12).toString('hex');
      const now = Date.now();
      await exec(
        `INSERT INTO device_sessions (session_id, user_id, device_name, is_tv, ip, location, created_at, last_seen_at, revoked)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
        [sid, Number(userId), String(deviceName || (isTv ? 'Android TV' : 'Mobil')), isTv ? 1 : 0, String(ip || ''), String(location || ''), now, now]
      );
      return sid;
    },
    async isDeviceSessionActive(sessionId) {
      if (!sessionId) return true;
      const res = await exec(
        `SELECT revoked FROM device_sessions WHERE session_id = ? LIMIT 1`,
        [String(sessionId)]
      );
      if (res.rows.length === 0) return false;
      return Number(res.rows[0].revoked || 0) === 0;
    },
    async touchDeviceSession(sessionId, ip = '') {
      if (!sessionId) return;
      const now = Date.now();
      if (ip) {
        await exec(
          `UPDATE device_sessions SET last_seen_at = ?, ip = ? WHERE session_id = ? AND revoked = 0`,
          [now, String(ip), String(sessionId)]
        );
      } else {
        await exec(
          `UPDATE device_sessions SET last_seen_at = ? WHERE session_id = ? AND revoked = 0`,
          [now, String(sessionId)]
        );
      }
    },
    async listUserDeviceSessions(userId) {
      const res = await exec(
        `SELECT session_id, user_id, device_name, is_tv, ip, location, created_at, last_seen_at
         FROM device_sessions
         WHERE user_id = ? AND revoked = 0
         ORDER BY last_seen_at DESC
         LIMIT 50`,
        [Number(userId)]
      );
      return res.rows.map((r) => ({
        sessionId: String(r.session_id),
        userId: String(r.user_id),
        deviceName: String(r.device_name || ''),
        isTv: Boolean(Number(r.is_tv || 0)),
        ip: String(r.ip || ''),
        location: String(r.location || ''),
        createdAt: Number(r.created_at || 0),
        lastSeenAt: Number(r.last_seen_at || 0)
      }));
    },
    async listAllDeviceSessions() {
      const res = await exec(
        `SELECT ds.session_id, ds.user_id, u.username, u.role, u.location_label AS user_location,
                ds.device_name, ds.is_tv, ds.ip, ds.location, ds.created_at, ds.last_seen_at
         FROM device_sessions ds
         LEFT JOIN app_users u ON u.id = ds.user_id
         WHERE ds.revoked = 0
         ORDER BY ds.last_seen_at DESC
         LIMIT 100`
      );
      return res.rows.map((r) => ({
        sessionId: String(r.session_id),
        userId: String(r.user_id),
        username: String(r.username || ''),
        role: String(r.role || 'user'),
        deviceName: String(r.device_name || ''),
        isTv: Boolean(Number(r.is_tv || 0)),
        ip: String(r.ip || ''),
        location: String(r.location || r.user_location || ''),
        createdAt: Number(r.created_at || 0),
        lastSeenAt: Number(r.last_seen_at || 0)
      }));
    },
    async revokeDeviceSession(sessionId, requesterUserId, allowAny = false) {
      if (allowAny) {
        await exec(`UPDATE device_sessions SET revoked = 1 WHERE session_id = ?`, [String(sessionId)]);
      } else {
        await exec(
          `UPDATE device_sessions SET revoked = 1 WHERE session_id = ? AND user_id = ?`,
          [String(sessionId), Number(requesterUserId)]
        );
      }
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
      const now = Date.now();
      const id = String(state.nextUserId++);
      state.users.push({
        id,
        username,
        usernameLower: lower,
        passwordHash,
        role: 'owner',
        lastIp: '',
        country: '',
        countryCode: '',
        region: '',
        city: '',
        location: '',
        lastSeenAt: now,
        createdAt: now
      });
      persist();
      return { id, username, role: 'owner' };
    },
    async createUser(username, passwordHash) {
      const lower = username.toLowerCase();
      if (state.users.some((u) => u.usernameLower === lower)) return null;
      const now = Date.now();
      const id = String(state.nextUserId++);
      state.users.push({
        id,
        username,
        usernameLower: lower,
        passwordHash,
        role: 'user',
        lastIp: '',
        country: '',
        countryCode: '',
        region: '',
        city: '',
        location: '',
        lastSeenAt: now,
        createdAt: now
      });
      persist();
      return { id, username, role: 'user' };
    },
    async findUserByUsername(username) {
      const lower = username.toLowerCase();
      const u = state.users.find((x) => x.usernameLower === lower);
      return u
        ? {
            id: u.id,
            username: u.username,
            passwordHash: u.passwordHash,
            role: u.role || 'user',
            lastIp: u.lastIp || '',
            location: u.location || ''
          }
        : null;
    },
    async findUserById(id) {
      const u = state.users.find((x) => x.id === String(id));
      return u
        ? {
            id: u.id,
            username: u.username,
            role: u.role || 'user',
            lastIp: u.lastIp || '',
            location: u.location || ''
          }
        : null;
    },
    async countUsers() {
      return state.users.length;
    },
    async updateUserSeen(userId, ip, timestamp) {
      const u = state.users.find((x) => x.id === String(userId));
      if (!u) return;
      if (ip) u.lastIp = ip;
      u.lastSeenAt = timestamp;
      persist();
    },
    async updateUserLocation(userId, ip, geo) {
      const u = state.users.find((x) => x.id === String(userId));
      if (!u) return;
      if (ip) u.lastIp = ip;
      u.country = geo.country || '';
      u.countryCode = geo.countryCode || '';
      u.region = geo.region || '';
      u.city = geo.city || '';
      u.location = geo.location || '';
      persist();
    },
    async listUsers() {
      return [...state.users]
        .sort((a, b) => {
          const roleDiff = (a.role === 'owner' ? 0 : 1) - (b.role === 'owner' ? 0 : 1);
          if (roleDiff !== 0) return roleDiff;
          return (b.lastSeenAt || b.createdAt || 0) - (a.lastSeenAt || a.createdAt || 0);
        })
        .map((u) => ({
          id: String(u.id),
          username: String(u.username),
          role: String(u.role || 'user'),
          ip: String(u.lastIp || ''),
          country: String(u.country || ''),
          countryCode: String(u.countryCode || ''),
          region: String(u.region || ''),
          city: String(u.city || ''),
          location: String(u.location || ''),
          lastSeenAt: Number(u.lastSeenAt || 0),
          createdAt: Number(u.createdAt || 0)
        }));
    },
    async deleteUser(userId) {
      const target = state.users.find((u) => u.id === String(userId));
      if (!target || target.role === 'owner') return;
      state.users = state.users.filter((u) => u.id !== String(userId));
      delete state.history[String(userId)];
      if (state.watchlist) delete state.watchlist[String(userId)];
      if (Array.isArray(state.deviceSessions)) {
        state.deviceSessions = state.deviceSessions.filter((s) => s.userId !== String(userId));
      }
      persist();
    },
    async listWatchlist(userId) {
      const list = Array.isArray(state.watchlist?.[userId]) ? state.watchlist[userId] : [];
      return [...list].sort((a, b) => b.addedAt - a.addedAt).slice(0, 100);
    },
    async upsertWatchlist(userId, item) {
      if (!state.watchlist) state.watchlist = {};
      const list = Array.isArray(state.watchlist[userId]) ? state.watchlist[userId] : [];
      const filtered = list.filter((x) => x.movieId !== item.movieId);
      const next = [item, ...filtered].slice(0, 100);
      state.watchlist[userId] = next;
      persist();
      return item;
    },
    async deleteWatchlist(userId, movieId) {
      if (!state.watchlist) return;
      const list = Array.isArray(state.watchlist[userId]) ? state.watchlist[userId] : [];
      state.watchlist[userId] = list.filter((x) => x.movieId !== movieId);
      persist();
    },
    async createTvCode(deviceName = 'Android TV', isTv = true) {
      if (!state.tvCodes) state.tvCodes = {};
      const now = Date.now();
      for (const [k, v] of Object.entries(state.tvCodes)) {
        if (v.expiresAt < now) delete state.tvCodes[k];
      }
      const code = String(crypto.randomInt(100000, 1000000));
      const expiresAt = now + 10 * 60 * 1000;
      state.tvCodes[code] = {
        userId: null,
        status: 'pending',
        deviceName: String(deviceName || 'Android TV'),
        isTv: Boolean(isTv),
        expiresAt
      };
      persist();
      return { code, expiresAt };
    },
    async authorizeTvCode(code, userId) {
      const rec = state.tvCodes?.[code];
      if (!rec) return { ok: false, reason: 'not_found' };
      if (rec.expiresAt < Date.now()) {
        delete state.tvCodes[code];
        persist();
        return { ok: false, reason: 'expired' };
      }
      rec.userId = String(userId);
      rec.status = 'authorized';
      persist();
      return { ok: true };
    },
    async pollTvCode(code) {
      const rec = state.tvCodes?.[code];
      if (!rec || rec.expiresAt < Date.now()) {
        if (rec) {
          delete state.tvCodes[code];
          persist();
        }
        return { status: 'expired' };
      }
      if (rec.status === 'authorized' && rec.userId) {
        const uid = String(rec.userId);
        const deviceName = String(rec.deviceName || 'Android TV');
        const isTv = Boolean(rec.isTv ?? true);
        delete state.tvCodes[code];
        persist();
        return { status: 'authorized', userId: uid, deviceName, isTv };
      }
      return { status: 'pending', expiresAt: rec.expiresAt };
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
    async clearHistory(userId) {
      state.history[userId] = [];
      persist();
    },
    async createDeviceSession(userId, deviceName, isTv, ip = '', location = '') {
      if (!Array.isArray(state.deviceSessions)) state.deviceSessions = [];
      const sid = crypto.randomBytes(12).toString('hex');
      const now = Date.now();
      state.deviceSessions.push({
        sessionId: sid,
        userId: String(userId),
        deviceName: String(deviceName || (isTv ? 'Android TV' : 'Mobil')),
        isTv: Boolean(isTv),
        ip: String(ip || ''),
        location: String(location || ''),
        createdAt: now,
        lastSeenAt: now,
        revoked: false
      });
      persist();
      return sid;
    },
    async isDeviceSessionActive(sessionId) {
      if (!sessionId) return true;
      const rec = (state.deviceSessions || []).find((s) => s.sessionId === String(sessionId));
      return Boolean(rec && !rec.revoked);
    },
    async touchDeviceSession(sessionId, ip = '') {
      if (!sessionId || !Array.isArray(state.deviceSessions)) return;
      const rec = state.deviceSessions.find((s) => s.sessionId === String(sessionId));
      if (!rec || rec.revoked) return;
      rec.lastSeenAt = Date.now();
      if (ip) rec.ip = String(ip);
      persist();
    },
    async listUserDeviceSessions(userId) {
      return (state.deviceSessions || [])
        .filter((s) => s.userId === String(userId) && !s.revoked)
        .sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0));
    },
    async listAllDeviceSessions() {
      const userMap = new Map(state.users.map((u) => [String(u.id), u]));
      return (state.deviceSessions || [])
        .filter((s) => !s.revoked)
        .sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0))
        .map((s) => {
          const u = userMap.get(String(s.userId));
          return {
            ...s,
            username: u?.username || '',
            role: u?.role || 'user',
            location: s.location || u?.location || ''
          };
        });
    },
    async revokeDeviceSession(sessionId, requesterUserId, allowAny = false) {
      if (!Array.isArray(state.deviceSessions)) return;
      const rec = state.deviceSessions.find((s) => s.sessionId === String(sessionId));
      if (!rec) return;
      if (allowAny || rec.userId === String(requesterUserId)) {
        rec.revoked = true;
        persist();
      }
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

const geoCache = new Map();

function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (!ip) return '';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1' || ip === '127.0.0.1') return '';
  return ip;
}

function isPublicIp(ip) {
  if (!ip) return false;
  if (
    ip.startsWith('10.') ||
    ip.startsWith('127.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('169.254.') ||
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip.startsWith('fe80:')
  ) {
    return false;
  }
  const m172 = ip.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return false;
  }
  return true;
}

function extractClientIp(req) {
  const candidates = [];
  const cfIp = req.headers['cf-connecting-ip'];
  if (cfIp) candidates.push(cfIp);
  const xff = req.headers['x-forwarded-for'];
  if (xff) {
    for (const part of String(xff).split(',')) {
      candidates.push(part.trim());
    }
  }
  const xReal = req.headers['x-real-ip'];
  if (xReal) candidates.push(xReal);
  candidates.push(req.socket?.remoteAddress || '');

  for (const c of candidates) {
    const ip = normalizeIp(c);
    if (isPublicIp(ip)) return ip;
  }
  for (const c of candidates) {
    const ip = normalizeIp(c);
    if (ip) return ip;
  }
  return '';
}

function formatLocationLabel({ city, region, country, countryCode }) {
  const parts = [];
  if (city) parts.push(city);
  if (region && region.toLowerCase() !== city.toLowerCase()) parts.push(region);
  if (country) {
    parts.push(countryCode ? `${country} (${countryCode})` : country);
  } else if (countryCode) {
    parts.push(countryCode);
  }
  return parts.join(', ');
}

async function lookupGeo(ip, headerCountryCode = '') {
  if (!isPublicIp(ip)) {
    const cc = String(headerCountryCode || '').trim().toUpperCase();
    return cc ? { country: '', countryCode: cc, region: '', city: '', location: cc } : null;
  }
  const cached = geoCache.get(ip);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value;
  }

  let geo = null;
  try {
    const resp = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(1800)
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data && data.success !== false && (data.country || data.city || data.country_code)) {
        const country = String(data.country || '').trim();
        const countryCode = String(data.country_code || '').trim().toUpperCase();
        const region = String(data.region || '').trim();
        const city = String(data.city || '').trim();
        geo = {
          country,
          countryCode,
          region,
          city,
          location: formatLocationLabel({ city, region, country, countryCode })
        };
      }
    }
  } catch {
    // Fallback below
  }

  if (!geo) {
    try {
      const resp = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
        signal: AbortSignal.timeout(1800),
        headers: { 'User-Agent': 'NetMoziAppServer/1.0' }
      });
      if (resp.ok) {
        const data = await resp.json();
        if (data && !data.error && (data.country_name || data.city || data.country_code)) {
          const country = String(data.country_name || '').trim();
          const countryCode = String(data.country_code || '').trim().toUpperCase();
          const region = String(data.region || '').trim();
          const city = String(data.city || '').trim();
          geo = {
            country,
            countryCode,
            region,
            city,
            location: formatLocationLabel({ city, region, country, countryCode })
          };
        }
      }
    } catch {
      // Ignore lookup failures
    }
  }

  if (!geo && headerCountryCode) {
    const cc = String(headerCountryCode || '').trim().toUpperCase();
    if (cc && cc !== 'XX' && cc !== 'T1') {
      geo = { country: '', countryCode: cc, region: '', city: '', location: cc };
    }
  }

  if (geo && geo.location) {
    if (geoCache.size > 500) geoCache.clear();
    geoCache.set(ip, { value: geo, expiresAt: Date.now() + 24 * 60 * 60 * 1000 });
  }
  return geo;
}

async function trackUserActivity(req, store, userId, previousIp = '', previousLocation = '', waitForGeo = false) {
  const ip = extractClientIp(req);
  const now = Date.now();
  await store.updateUserSeen(userId, ip, now).catch(() => {});

  const needsGeo = isPublicIp(ip) && (ip !== previousIp || !previousLocation);
  if (!needsGeo) return;

  const headerCc = req.headers['cf-ipcountry'] || '';
  const work = async () => {
    const geo = await lookupGeo(ip, headerCc);
    if (geo && geo.location) {
      await store.updateUserLocation(userId, ip, geo);
    }
  };

  if (waitForGeo) {
    await Promise.race([
      work().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 1400))
    ]);
  } else {
    work().catch(() => {});
  }
}

function getBearerUser(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  return verifyToken(auth.slice(7).trim());
}

async function getValidUser(req, store) {
  const tokenUser = getBearerUser(req);
  if (!tokenUser) return null;
  if (tokenUser.sid) {
    const active = await store.isDeviceSessionActive(tokenUser.sid);
    if (!active) return null;
    store.touchDeviceSession(tokenUser.sid, extractClientIp(req)).catch(() => {});
  }
  const dbUser = await store.findUserById(tokenUser.id);
  if (!dbUser) return null;
  return { ...dbUser, sid: tokenUser.sid || '' };
}

async function requireOwner(req, store) {
  const tokenUser = getBearerUser(req);
  if (!tokenUser || tokenUser.role !== 'owner') return null;
  if (tokenUser.sid) {
    const active = await store.isDeviceSessionActive(tokenUser.sid);
    if (!active) return null;
    store.touchDeviceSession(tokenUser.sid, extractClientIp(req)).catch(() => {});
  }
  const dbUser = await store.findUserById(tokenUser.id);
  if (!dbUser || dbUser.role !== 'owner') return null;
  return { ...dbUser, sid: tokenUser.sid || '' };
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

function mergeCookieHeader(existingCookie, setCookieHeaders) {
  const map = new Map();
  for (const part of String(existingCookie || '').split(';')) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const name = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    if (name && value) map.set(name, value);
  }
  let updated = false;
  for (const raw of setCookieHeaders || []) {
    const firstPart = String(raw || '').split(';')[0].trim();
    const eq = firstPart.indexOf('=');
    if (eq <= 0) continue;
    const name = firstPart.slice(0, eq).trim();
    const value = firstPart.slice(eq + 1).trim();
    if (!name || value.toLowerCase() === 'deleted') continue;
    if (/max-age=0\b/i.test(raw)) continue;
    if (map.get(name) !== value) {
      map.set(name, value);
      updated = true;
    }
  }
  const merged = Array.from(map.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
  return { merged, updated };
}

let lastNetMoziKeepAliveAt = 0;
let keepAliveInFlight = null;

async function keepAliveNetMoziSession(store, force = false) {
  const now = Date.now();
  if (!force && now - lastNetMoziKeepAliveAt < 10 * 60 * 1000) {
    return;
  }
  if (keepAliveInFlight) return keepAliveInFlight;
  lastNetMoziKeepAliveAt = now;

  keepAliveInFlight = (async () => {
    try {
      const cfg = await resolveServiceLinkConfig(store);
      if (!cfg.cookie) return;
      const headers = {
        'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Cookie': cfg.cookie
      };
      if (cfg.headerName && cfg.headerValue) headers[cfg.headerName] = cfg.headerValue;

      const resp = await fetch(`${NETMOZI_BASE_URL}/`, {
        method: 'GET',
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(8000)
      });
      const setCookies = typeof resp.headers.getSetCookie === 'function'
        ? resp.headers.getSetCookie()
        : (resp.headers.get('set-cookie') ? [resp.headers.get('set-cookie')] : []);
      if (setCookies.length > 0) {
        const { merged, updated } = mergeCookieHeader(cfg.cookie, setCookies);
        if (updated && merged) {
          await store.setSetting('netmozi_service_cookie', merged);
        }
      }
    } catch {
      // Non-fatal keep-alive error
    } finally {
      keepAliveInFlight = null;
    }
  })();

  return keepAliveInFlight;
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

  setInterval(() => {
    keepAliveNetMoziSession(store, true).catch(() => {});
  }, 15 * 60 * 1000).unref();

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        sendJson(res, 204, {});
        return;
      }

      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        keepAliveNetMoziSession(store, false).catch(() => {});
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
        const deviceName = String(body.deviceName || '').trim().slice(0, 80);
        const isTv = Boolean(body.isTv);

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
        await trackUserActivity(req, store, user.id, '', '', true);
        const fresh = await store.findUserById(user.id);
        const sid = await store.createDeviceSession(user.id, deviceName || (isTv ? 'Android TV' : 'Mobil'), isTv, extractClientIp(req), fresh?.location || '');
        sendJson(res, 201, { token: signToken(user, sid), user });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        const deviceName = String(body.deviceName || '').trim().slice(0, 80);
        const isTv = Boolean(body.isTv);

        const found = await store.findUserByUsername(username);
        if (!found || !verifyPassword(password, found.passwordHash)) {
          sendJson(res, 401, { error: 'Hibás felhasználónév vagy jelszó.' });
          return;
        }
        const user = { id: found.id, username: found.username, role: found.role || 'user' };
        await trackUserActivity(req, store, found.id, found.lastIp || '', found.location || '', true);
        const fresh = await store.findUserById(found.id);
        const sid = await store.createDeviceSession(found.id, deviceName || (isTv ? 'Android TV' : 'Mobil'), isTv, extractClientIp(req), fresh?.location || found.location || '');
        sendJson(res, 200, { token: signToken(user, sid), user });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/auth/me') {
        const tokenUser = getBearerUser(req);
        if (!tokenUser) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        if (tokenUser.sid) {
          const active = await store.isDeviceSessionActive(tokenUser.sid);
          if (!active) {
            sendJson(res, 401, { error: 'Ez az eszköz ki lett léptetve.' });
            return;
          }
          store.touchDeviceSession(tokenUser.sid, extractClientIp(req)).catch(() => {});
        }
        const dbUser = await store.findUserById(tokenUser.id);
        if (!dbUser) {
          sendJson(res, 401, { error: 'A fiók nem található.' });
          return;
        }
        trackUserActivity(req, store, dbUser.id, dbUser.lastIp || '', dbUser.location || '', false).catch(() => {});
        sendJson(res, 200, {
          user: { id: dbUser.id, username: dbUser.username, role: dbUser.role || 'user' },
          sessionId: tokenUser.sid || ''
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/tv-code') {
        const body = await readJsonBody(req);
        const deviceName = String(body.deviceName || 'Android TV').trim().slice(0, 80);
        const isTv = body.isTv !== undefined ? Boolean(body.isTv) : true;
        const created = await store.createTvCode(deviceName, isTv);
        sendJson(res, 201, created);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/tv-code/authorize') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges a telefonon.' });
          return;
        }
        const body = await readJsonBody(req);
        const code = String(body.code || '').replace(/\D+/g, '').trim();
        if (code.length !== 6) {
          sendJson(res, 400, { error: 'Add meg a TV-n látható 6 jegyű kódot!' });
          return;
        }
        const resAuth = await store.authorizeTvCode(code, user.id);
        if (!resAuth.ok) {
          sendJson(res, 404, {
            error: resAuth.reason === 'expired'
              ? 'Ez a TV-kód lejárt, kérj újat a TV-n.'
              : 'Hibás vagy lejárt 6 jegyű TV-kód.'
          });
          return;
        }
        sendJson(res, 200, { ok: true, message: 'A TV sikeresen beléptetve!' });
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/auth/tv-code/')) {
        const code = pathname.slice('/api/auth/tv-code/'.length).replace(/\D+/g, '').trim();
        if (code.length !== 6) {
          sendJson(res, 400, { status: 'invalid', error: 'Érvénytelen kód.' });
          return;
        }
        const polled = await store.pollTvCode(code);
        if (polled.status === 'expired') {
          sendJson(res, 404, { status: 'expired', error: 'A TV-kód lejárt.' });
          return;
        }
        if (polled.status === 'authorized' && polled.userId) {
          const dbUser = await store.findUserById(polled.userId);
          if (!dbUser) {
            sendJson(res, 404, { status: 'expired', error: 'A fiók nem található.' });
            return;
          }
          const user = { id: dbUser.id, username: dbUser.username, role: dbUser.role || 'user' };
          await trackUserActivity(req, store, user.id, dbUser.lastIp || '', dbUser.location || '', false);
          const sid = await store.createDeviceSession(
            user.id,
            polled.deviceName || 'Android TV',
            polled.isTv !== undefined ? Boolean(polled.isTv) : true,
            extractClientIp(req),
            dbUser.location || ''
          );
          sendJson(res, 200, { status: 'authorized', token: signToken(user, sid), user, sessionId: sid });
          return;
        }
        sendJson(res, 200, { status: 'pending', expiresAt: polled.expiresAt });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/watchlist') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const items = await store.listWatchlist(user.id);
        sendJson(res, 200, { items });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/watchlist') {
        const user = await getValidUser(req, store);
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
        const item = await store.upsertWatchlist(user.id, {
          movieId,
          title,
          detailUrl,
          posterUrl: String(body.posterUrl || ''),
          year: String(body.year || ''),
          rating: String(body.rating || ''),
          isSeries: Boolean(body.isSeries),
          addedAt: Number(body.addedAt || Date.now())
        });
        sendJson(res, 200, { ok: true, item });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/watchlist/')) {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const movieId = decodeURIComponent(pathname.slice('/api/watchlist/'.length)).trim();
        if (movieId) {
          await store.deleteWatchlist(user.id, movieId);
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/history') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const items = await store.listHistory(user.id);
        sendJson(res, 200, { items });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/history') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        trackUserActivity(req, store, user.id, user.lastIp || '', user.location || '', false).catch(() => {});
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

      if (req.method === 'DELETE' && pathname === '/api/history') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        await store.clearHistory(user.id);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/history/')) {
        const user = await getValidUser(req, store);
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

      if (req.method === 'GET' && pathname === '/api/devices') {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const devices = (await store.listUserDeviceSessions(user.id)).map((d) => ({
          ...d,
          username: user.username,
          role: user.role,
          isCurrent: Boolean(user.sid && d.sessionId === user.sid)
        }));
        sendJson(res, 200, { devices, currentSessionId: user.sid || '' });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/devices/')) {
        const user = await getValidUser(req, store);
        if (!user) {
          sendJson(res, 401, { error: 'Bejelentkezés szükséges.' });
          return;
        }
        const sid = decodeURIComponent(pathname.slice('/api/devices/'.length)).trim();
        if (sid) {
          await store.revokeDeviceSession(sid, user.id, false);
        }
        sendJson(res, 200, { ok: true, revokedSessionId: sid });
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

      if (req.method === 'GET' && pathname === '/api/owner/devices') {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók férhet hozzá.' });
          return;
        }
        const devices = (await store.listAllDeviceSessions()).map((d) => ({
          ...d,
          isCurrent: Boolean(owner.sid && d.sessionId === owner.sid)
        }));
        sendJson(res, 200, { devices });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/owner/devices/')) {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók férhet hozzá.' });
          return;
        }
        const sid = decodeURIComponent(pathname.slice('/api/owner/devices/'.length)).trim();
        if (sid) {
          await store.revokeDeviceSession(sid, owner.id, true);
        }
        sendJson(res, 200, { ok: true, revokedSessionId: sid });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/owner/users') {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók férhet hozzá.' });
          return;
        }
        let users = await store.listUsers();
        const pendingGeo = users.filter((u) => !u.location && isPublicIp(u.ip)).slice(0, 5);
        if (pendingGeo.length > 0) {
          await Promise.all(
            pendingGeo.map(async (u) => {
              const geo = await lookupGeo(u.ip).catch(() => null);
              if (geo && geo.location) {
                await store.updateUserLocation(u.id, u.ip, geo).catch(() => {});
              }
            })
          );
          users = await store.listUsers();
        }
        sendJson(res, 200, { users });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/owner/users/')) {
        const owner = await requireOwner(req, store);
        if (!owner) {
          sendJson(res, 403, { error: 'Csak az owner fiók törölhet felhasználót.' });
          return;
        }
        const targetId = decodeURIComponent(pathname.slice('/api/owner/users/'.length)).trim();
        if (!targetId) {
          sendJson(res, 400, { error: 'Hiányzó felhasználó azonosító.' });
          return;
        }
        const targetUser = await store.findUserById(targetId);
        if (!targetUser) {
          sendJson(res, 404, { error: 'A felhasználó nem található.' });
          return;
        }
        if (targetUser.role === 'owner' || targetUser.id === owner.id) {
          sendJson(res, 400, { error: 'Az owner fiók nem törölhető.' });
          return;
        }
        await store.deleteUser(targetId);
        sendJson(res, 200, { ok: true, deletedUserId: targetId });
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
          lastNetMoziKeepAliveAt = Date.now();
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
        lastNetMoziKeepAliveAt = 0;
        sendJson(res, 200, { ok: true, serviceLinksConfigured: false });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/netmozi/service-session') {
        await Promise.race([
          keepAliveNetMoziSession(store, false).catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 1500))
        ]);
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
