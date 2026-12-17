'use strict';
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');

const file = path.join(config.dirs.data, 'vault.sqlite');
const db = new DatabaseSync(file);
db.exec(`
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email TEXT UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('member','admin')),
  verified INTEGER NOT NULL DEFAULT 0,
  suspended INTEGER NOT NULL DEFAULT 0,
  must_change INTEGER NOT NULL DEFAULT 0,
  totp_secret TEXT, totp_last INTEGER NOT NULL DEFAULT 0, recovery TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL, ip TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS credits(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  UNIQUE(name,url)
);
CREATE TABLE IF NOT EXISTS media(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
  credit_id INTEGER REFERENCES credits(id) ON DELETE SET NULL,
  orig_name TEXT NOT NULL, stored_name TEXT NOT NULL, ext TEXT, mime TEXT, kind TEXT,
  size INTEGER NOT NULL, sha256 TEXT, duration REAL, has_thumb INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'processing' CHECK(status IN ('processing','pending','approved','rejected')),
  scan TEXT NOT NULL DEFAULT 'waiting', note TEXT NOT NULL DEFAULT '', auto_publish INTEGER NOT NULL DEFAULT 0,
  views INTEGER NOT NULL DEFAULT 0, downloads INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, published_at INTEGER
);
CREATE INDEX IF NOT EXISTS media_status ON media(status, published_at);
CREATE INDEX IF NOT EXISTS media_sha ON media(sha256);
CREATE TABLE IF NOT EXISTS likes(
  media_id TEXT NOT NULL REFERENCES media(id) ON DELETE CASCADE, voter TEXT NOT NULL, PRIMARY KEY(media_id, voter)
);
CREATE TABLE IF NOT EXISTS uploads(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  meta TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT, ip TEXT, action TEXT NOT NULL, detail TEXT
);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until INTEGER NOT NULL, reason TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`);

const cache = new Map();
const stmt = (sql) => { let s = cache.get(sql); if (!s) cache.set(sql, (s = db.prepare(sql))); return s; };
const get = (sql, ...p) => stmt(sql).get(...p);
const all = (sql, ...p) => stmt(sql).all(...p);
const run = (sql, ...p) => stmt(sql).run(...p);

const defaults = { site_name: 'Media Vault', page_size: '4', registration_open: '1', uploads_open: '1' };
for (const [k, v] of Object.entries(defaults)) run('INSERT OR IGNORE INTO settings VALUES(?,?)', k, v);
if (!get('SELECT 1 FROM categories')) {
  for (const n of ['ดนตรี', 'ภาพยนตร์สั้น', 'การศึกษา', 'พอดแคสต์', 'เกม', 'อื่น ๆ']) run('INSERT INTO categories(name) VALUES(?)', n);
}
const setting = (k) => get('SELECT value FROM settings WHERE key=?', k)?.value;

module.exports = { db, get, all, run, setting, file };
