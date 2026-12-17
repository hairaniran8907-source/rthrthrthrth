'use strict';
const express = require('express');
const path = require('node:path');
const config = require('./config');
const { get, run } = require('./db');
const sec = require('./security');
const media = require('./media');
const { backup } = require('./backup');
const { cleanStale } = require('./routes/upload');
const { page, html } = require('./views');

async function seedAdmin() {
  if (get("SELECT 1 FROM users WHERE role='admin'")) return;
  run("INSERT INTO users(username,email,password_hash,role,verified,must_change,created_at) VALUES('admin',NULL,?,'admin',1,1,?)",
    await sec.hashPassword(config.adminPassword), Date.now());
  console.log('สร้างบัญชีแอดมิน "admin" แล้ว — เข้า /admin และเปลี่ยนรหัสผ่านทันที');
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', config.trustProxy);
app.use(sec.headers, sec.banGate);
app.use('/static', express.static(path.join(config.root, 'public'), { maxAge: '1h' }));
app.get('/healthz', (_req, res) => res.send('ok'));
app.get('/robots.txt', (_req, res) => res.type('text').send('User-agent: *\nDisallow: /admin\nDisallow: /api\n'));
app.use(sec.limit('global', 600, 60_000));
const parse = express.urlencoded({ extended: false, limit: '50kb' });
// Express 5 ปล่อย req.body เป็น undefined เมื่อไม่มีข้อมูล
const form = [parse, (req, _res, next) => { req.body ??= {}; next(); }];
app.use('/admin', sec.context('admin'), form, require('./routes/admin'));
app.use(sec.context('member'), form, require('./routes/auth'), require('./routes/public'));
app.use((req, res) => res.status(404).send(page(req, 'ไม่พบหน้า', html`<p class="empty">ไม่พบหน้าที่ต้องการ</p>`)));
app.use((err, req, res, _next) => {
  if (!err.status || err.status >= 500) { console.error(err); sec.alert('server_error', `${req.method} ${req.path}: ${err.message}`); }
  if (!res.headersSent) res.status(err.status || 500).type('text').send('เกิดข้อผิดพลาด');
});

async function start() {
  await seedAdmin();
  media.resume();
  const daily = () => backup().catch((e) => sec.alert('backup', `สำรองข้อมูลอัตโนมัติไม่สำเร็จ: ${e.message}`));
  setTimeout(daily, 60_000).unref();
  setInterval(daily, 24 * 3600_000).unref();
  setInterval(() => cleanStale().catch(console.error), 3600_000).unref();
  const server = app.listen(config.port, config.host, () => console.log(`Media Vault: ${config.baseUrl}`));
  server.requestTimeout = 10 * 60_000;
  server.headersTimeout = 30_000;
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 5000).unref(); });
}
start().catch((e) => { console.error(e); process.exit(1); });
