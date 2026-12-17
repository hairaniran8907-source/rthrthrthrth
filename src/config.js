'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const root = path.join(__dirname, '..');
const envFile = path.join(root, '.env');
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);
const env = process.env;

const dataDir = path.resolve(root, env.DATA_DIR || 'data');
const dirs = {
  data: dataDir,
  media: path.join(dataDir, 'media'),
  thumbs: path.join(dataDir, 'thumbs'),
  tmp: path.join(dataDir, 'tmp'),
  backups: path.resolve(root, env.BACKUP_DIR || path.join(dataDir, 'backups')),
};
for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

// กุญแจลับ: ใช้ค่าจาก APP_SECRET หรือสร้างครั้งเดียวแล้วเก็บไว้ใน data/
let secret = env.APP_SECRET;
if (!secret) {
  const f = path.join(dataDir, 'secret.key');
  if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(48).toString('hex'), { mode: 0o600 });
  secret = fs.readFileSync(f, 'utf8').trim();
}
if (secret.length < 32) throw new Error('APP_SECRET ต้องยาวอย่างน้อย 32 ตัวอักษร');

const num = (v, d) => (v === undefined || v === '' || Number.isNaN(Number(v)) ? d : Number(v));
const baseUrl = (env.BASE_URL || `http://localhost:${num(env.PORT, 3000)}`).replace(/\/+$/, '');

module.exports = {
  root, dirs, secret, baseUrl,
  port: num(env.PORT, 3000),
  host: env.HOST || '0.0.0.0',
  secureCookies: baseUrl.startsWith('https://'),
  trustProxy: num(env.TRUST_PROXY, 0),
  adminPassword: env.ADMIN_INITIAL_PASSWORD || '45454toon',
  adminEmail: env.ADMIN_EMAIL || '',
  smtp: env.SMTP_HOST ? {
    host: env.SMTP_HOST, port: num(env.SMTP_PORT, 587),
    secure: env.SMTP_SECURE === 'true',
    auth: env.SMTP_USER ? { user: env.SMTP_USER, pass: env.SMTP_PASS } : undefined,
  } : null,
  mailFrom: env.MAIL_FROM || 'Media Vault <no-reply@localhost>',
  clamHost: env.CLAMD_HOST || '',
  clamPort: num(env.CLAMD_PORT, 3310),
  requireScan: env.REQUIRE_SCAN !== 'false',
  maxUploadBytes: num(env.MAX_UPLOAD_GB, 0) * 1024 ** 3, // 0 = จำกัดด้วยพื้นที่ดิสก์
  diskReserveBytes: num(env.DISK_RESERVE_GB, 2) * 1024 ** 3,
  chunkBytes: num(env.CHUNK_MB, 8) * 1024 ** 2,
  turnstileSite: env.TURNSTILE_SITE_KEY || '',
  turnstileSecret: env.TURNSTILE_SECRET_KEY || '',
  adminAllowIps: (env.ADMIN_ALLOWED_IPS || '').split(',').map((s) => s.trim()).filter(Boolean),
};
