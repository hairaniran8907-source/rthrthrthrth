'use strict';
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const config = require('./config');
const { get, run } = require('./db');
const mail = require('./mail');

const scrypt = promisify(crypto.scrypt);
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 };
const now = () => Date.now();
const random = (n = 32) => crypto.randomBytes(n).toString('base64url');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const hmac = (s) => crypto.createHmac('sha256', config.secret).update(s).digest('base64url');
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt, 64, SCRYPT);
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}
async function verifyPassword(pw, stored) {
  const [, salt, key] = String(stored).split('$');
  const expected = Buffer.from(key || '', 'base64');
  const actual = await scrypt(String(pw), Buffer.from(salt || '', 'base64'), 64, SCRYPT);
  return expected.length === 64 && crypto.timingSafeEqual(actual, expected);
}

/* ---------- บันทึกกิจกรรม / แจ้งเตือน ---------- */
function audit(req, action, detail = '') {
  run('INSERT INTO audit(ts,actor,ip,action,detail) VALUES(?,?,?,?,?)',
    now(), req?.user?.username || null, req?.ip || null, action, String(detail).slice(0, 500));
}
const lastMail = new Map();
function alert(kind, message) {
  run('INSERT INTO alerts(ts,kind,message) VALUES(?,?,?)', now(), kind, message.slice(0, 500));
  console.warn(`[ALERT ${kind}] ${message}`);
  if (config.adminEmail && now() - (lastMail.get(kind) || 0) > 15 * 60_000) {
    lastMail.set(kind, now());
    mail.send(config.adminEmail, `[Media Vault] แจ้งเตือน: ${kind}`, message).catch((e) => console.error(e.message));
  }
}

/* ---------- Rate limit + ตรวจจับ IP ผิดปกติ ---------- */
const buckets = new Map();
const strikes = new Map();
function hit(key, limit, windowMs) {
  const t = now();
  let b = buckets.get(key);
  if (!b || b.reset <= t) buckets.set(key, (b = { count: 0, reset: t + windowMs }));
  b.count += 1;
  return b.count <= limit;
}
function strike(req, reason, weight = 1) {
  const t = now();
  let s = strikes.get(req.ip);
  if (!s || s.reset <= t) strikes.set(req.ip, (s = { score: 0, reset: t + 10 * 60_000 }));
  s.score += weight;
  if (s.score >= 30) {
    strikes.delete(req.ip);
    run('INSERT OR REPLACE INTO bans VALUES(?,?,?)', req.ip, t + 60 * 60_000, reason);
    alert('suspicious_ip', `บล็อก IP ${req.ip} เป็นเวลา 1 ชั่วโมง (${reason})`);
  }
}
function banGate(req, res, next) {
  const ban = get('SELECT until FROM bans WHERE ip=?', req.ip);
  if (ban && ban.until > now()) return res.status(403).type('text').send('IP นี้ถูกระงับชั่วคราว');
  next();
}
const limit = (name, max, windowMs) => (req, res, next) => {
  if (hit(`${name}:${req.ip}`, max, windowMs)) return next();
  strike(req, `เกินขีดจำกัด ${name}`);
  res.set('Retry-After', String(Math.ceil(windowMs / 1000))).status(429).type('text').send('คำขอมากเกินไป กรุณารอสักครู่');
};
setInterval(() => {
  const t = now();
  for (const m of [buckets, strikes]) for (const [k, v] of m) if (v.reset <= t) m.delete(k);
  run('DELETE FROM bans WHERE until<?', t);
  run('DELETE FROM sessions WHERE expires_at<?', t);
  run('DELETE FROM tokens WHERE expires_at<?', t);
}, 60_000).unref();

/* ---------- Headers ---------- */
function headers(req, res, next) {
  const ts = config.turnstileSite ? ' https://challenges.cloudflare.com' : '';
  res.set({
    'Content-Security-Policy': `default-src 'self'; script-src 'self'${ts}; frame-src 'self'${ts}; img-src 'self' data:; style-src 'self'; media-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
  });
  if (config.secureCookies) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
}

/* ---------- Cookie / Session / CSRF ---------- */
function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const cookieOpts = (path, maxAge) => ({ httpOnly: true, sameSite: 'lax', secure: config.secureCookies, path, maxAge });
const SCOPES = {
  member: { name: 'sid', path: '/', ttl: 7 * 86400_000 },
  admin: { name: 'asid', path: '/admin', ttl: 2 * 3600_000 },
};

function createSession(req, res, userId, scope) {
  const s = SCOPES[scope];
  const token = random();
  run('INSERT INTO sessions VALUES(?,?,?,?,?,?)', sha(token), userId, scope, req.ip, now(), now() + s.ttl);
  res.cookie(s.name, token, cookieOpts(s.path, s.ttl));
  return token;
}
function destroySession(req, res, scope) {
  const s = SCOPES[scope];
  const token = cookies(req)[s.name];
  if (token) run('DELETE FROM sessions WHERE token_hash=?', sha(token));
  res.clearCookie(s.name, { path: s.path });
}

// โหลดผู้ใช้จาก session และเตรียม CSRF token (ผูกกับ session หรือ cookie ผู้เยี่ยมชม)
const context = (scope) => (req, res, next) => {
  const c = cookies(req);
  let visitor = c.vid;
  if (!visitor || !/^[\w-]{20,40}$/.test(visitor)) {
    visitor = random(18);
    res.cookie('vid', visitor, cookieOpts('/', 365 * 86400_000));
  }
  req.visitor = visitor;
  req.user = null;
  const token = c[SCOPES[scope].name];
  if (token) {
    req.user = get(`SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
      WHERE s.token_hash=? AND s.scope=? AND s.expires_at>? AND u.suspended=0`, sha(token), scope, now()) || null;
  }
  req.csrf = hmac(req.user ? `s:${token}` : `v:${visitor}`);
  res.set('Cache-Control', 'no-store');
  next();
};

function csrfProtect(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  const site = req.headers['sec-fetch-site'];
  const sent = req.headers['x-csrf-token'] || req.body?._csrf || '';
  const badOrigin = (origin && origin !== new URL(config.baseUrl).origin) || site === 'cross-site';
  if (badOrigin || !safeEqual(sent, req.csrf)) {
    strike(req, 'CSRF token ไม่ถูกต้อง', 2);
    return res.status(403).type('text').send('คำขอไม่ถูกต้อง (CSRF) กรุณารีเฟรชหน้าแล้วลองใหม่ และตรวจว่า BASE_URL ตรงกับที่อยู่เว็บ');
  }
  next();
}

/* ---------- ป้องกัน Bot ---------- */
async function botCheck(req) {
  if (req.body.website) return false; // honeypot
  if (!config.turnstileSecret) return true;
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', signal: AbortSignal.timeout(8000),
      body: new URLSearchParams({ secret: config.turnstileSecret, response: req.body['cf-turnstile-response'] || '', remoteip: req.ip }),
    });
    return (await r.json()).success === true;
  } catch { return false; }
}

/* ---------- TOTP (RFC 6238) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function newTotpSecret() {
  return Array.from(crypto.randomBytes(32), (b) => B32[b % 32]).join('');
}
function totpAt(secret, counter) {
  let bits = '';
  for (const ch of secret) bits += B32.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', key).update(msg).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
// คืนค่า counter ที่ใช้ หรือ 0 ถ้าไม่ผ่าน (กันการใช้รหัสซ้ำด้วย last)
function checkTotp(secret, code, last = 0) {
  const c = Math.floor(now() / 30_000);
  for (const d of [0, -1, 1]) if (c + d > last && safeEqual(totpAt(secret, c + d), String(code).trim())) return c + d;
  return 0;
}
const encKey = () => crypto.createHash('sha256').update(`enc:${config.secret}`).digest();
function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
}
function decrypt(blob) {
  const [iv, tag, data] = blob.split('.').map((s) => Buffer.from(s, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', encKey(), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]).toString('utf8');
}

module.exports = {
  now, random, sha, hmac, hashPassword, verifyPassword, audit, alert, hit, strike, banGate, limit, headers,
  context, createSession, destroySession, csrfProtect, botCheck,
  newTotpSecret, totpAt, checkTotp, encrypt, decrypt,
};
