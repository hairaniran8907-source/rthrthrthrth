'use strict';
const express = require('express');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const QRCode = require('qrcode');
const config = require('../config');
const { get, all, run, setting } = require('../db');
const sec = require('../security');
const media = require('../media');
const v = require('../views');
const { html, adminPage: view } = v;
const { text, cleanUrl, readMeta, creditId, metaFields, MEDIA_SQL, freeBytes } = require('../common');
const { sendMedia, sendThumb } = require('./serve');
const { uploadApi, uploadForm } = require('./upload');
const { backup } = require('../backup');

const r = express.Router();
const post = (p, ...h) => r.post(p, sec.csrfProtect, ...h);
const back = (res, to, msg) => res.redirect(303, msg ? `${to}${to.includes('?') ? '&' : '?'}msg=${encodeURIComponent(msg)}` : to);
const send = (req, res, title, body) => res.send(view(req, title, body, { flash: text(req.query.msg, 200) }));
const button = (req, action, label, cls = 'btn', confirm = '') => html`<form class="inline" method="post" action="${action}" ${confirm ? html`data-confirm="${confirm}"` : ''}>${v.csrfField(req)}<button class="${cls}">${label}</button></form>`;
const table = (heads, rows) => html`<div class="table"><table><tr>${heads.map((h) => html`<th>${h}</th>`)}</tr>${rows.length ? rows : html`<tr><td colspan="${heads.length}">ไม่มีข้อมูล</td></tr>`}</table></div>`;
const pageNo = (req) => Math.max(1, Math.floor(Number(req.query.page)) || 1);

if (config.adminAllowIps.length) {
  r.use((req, res, next) => (config.adminAllowIps.includes(req.ip) ? next() : res.sendStatus(404)));
}

/* ---------- เข้าสู่ระบบ ---------- */
const loginView = (req, msg) => view(req, 'เข้าสู่ระบบผู้ดูแล', html`<form class="card form" method="post" action="/admin/login">${v.csrfField(req)}${v.honeypot}
<label>ชื่อผู้ใช้<input name="username" required autocomplete="username"></label>
<label>รหัสผ่าน<input type="password" name="password" required autocomplete="current-password"></label>
<label>รหัส 2FA หรือรหัสกู้คืน (ถ้าเปิดใช้)<input name="code" autocomplete="one-time-code" maxlength="30"></label>${v.turnstile()}
<button class="btn">เข้าสู่ระบบ</button></form>`, { flash: msg });
r.get('/login', (req, res) => res.send(loginView(req)));
post('/login', sec.limit('admin-login', 10, 10 * 60_000), async (req, res) => {
  const name = text(req.body.username, 50);
  const u = get("SELECT * FROM users WHERE username=? AND role='admin'", name);
  let ok = !!u && !req.body.website && await sec.botCheck(req) && await sec.verifyPassword(String(req.body.password || '').slice(0, 200), u.password_hash);
  if (ok && u.totp_secret) {
    const code = text(req.body.code, 30);
    const counter = sec.checkTotp(sec.decrypt(u.totp_secret), code, u.totp_last);
    const list = JSON.parse(u.recovery || '[]');
    if (counter) run('UPDATE users SET totp_last=? WHERE id=?', counter, u.id);
    else if (list.includes(sec.sha(code))) run('UPDATE users SET recovery=? WHERE id=?', JSON.stringify(list.filter((h) => h !== sec.sha(code))), u.id);
    else ok = false;
  }
  if (!ok) {
    sec.strike(req, 'เข้าสู่ระบบแอดมินผิดพลาด', 5);
    sec.audit(req, 'admin.login_fail', name);
    if (!sec.hit(`adminfail:${req.ip}`, 4, 10 * 60_000)) sec.alert('admin_bruteforce', `พยายามเข้าแอดมินผิดซ้ำจาก ${req.ip}`);
    return res.status(401).send(loginView(req, 'ข้อมูลเข้าสู่ระบบไม่ถูกต้อง'));
  }
  sec.destroySession(req, res, 'admin');
  sec.createSession(req, res, u.id, 'admin');
  sec.audit({ ip: req.ip, user: u }, 'admin.login');
  res.redirect(303, u.must_change ? '/admin/password' : '/admin');
});

r.use((req, res, next) => (req.user?.role === 'admin' ? next() : req.method === 'GET' ? res.redirect('/admin/login') : res.sendStatus(401)));
post('/logout', (req, res) => { sec.destroySession(req, res, 'admin'); res.redirect(303, '/admin/login'); });

/* ---------- รหัสผ่าน (บังคับเปลี่ยนครั้งแรก) ---------- */
const passwordForm = (req) => html`<form class="card form" method="post" action="/admin/password">${v.csrfField(req)}
<label>รหัสผ่านเดิม<input type="password" name="current" required autocomplete="current-password"></label>
<label>รหัสผ่านใหม่ (อย่างน้อย 12 ตัว)<input type="password" name="password" required minlength="12" maxlength="200" autocomplete="new-password"></label>
<label>ยืนยันรหัสผ่านใหม่<input type="password" name="confirm" required minlength="12" maxlength="200" autocomplete="new-password"></label>
<button class="btn">เปลี่ยนรหัสผ่าน</button></form>`;
r.get('/password', (req, res) => send(req, res, 'เปลี่ยนรหัสผ่าน', html`${req.user.must_change ? html`<p class="flash">ต้องเปลี่ยนรหัสผ่านเริ่มต้นก่อนใช้งาน</p>` : ''}${passwordForm(req)}`));
post('/password', sec.limit('admin-pw', 10, 10 * 60_000), async (req, res) => {
  const { current, password, confirm } = req.body;
  const bad = typeof password !== 'string' || password.length < 12 || password.length > 200 || password !== confirm
    || password === config.adminPassword || password === current || !await sec.verifyPassword(String(current || ''), req.user.password_hash);
  if (bad) return back(res, '/admin/password', 'เปลี่ยนไม่ได้: ตรวจรหัสเดิม รหัสใหม่ต้องยาว 12 ตัวขึ้นไป ตรงกัน และไม่ซ้ำของเดิม');
  run('UPDATE users SET password_hash=?, must_change=0 WHERE id=?', await sec.hashPassword(password), req.user.id);
  run('DELETE FROM sessions WHERE user_id=?', req.user.id);
  sec.createSession(req, res, req.user.id, 'admin');
  sec.audit(req, 'admin.password_change');
  back(res, '/admin', 'เปลี่ยนรหัสผ่านแล้ว แนะนำให้เปิด 2FA ที่เมนูความปลอดภัย');
});
r.use((req, res, next) => (req.user.must_change ? res.redirect(303, '/admin/password') : next()));

/* ---------- ภาพรวม ---------- */
r.get('/', (req, res) => {
  const n = (sql) => get(sql).n;
  const stats = [['รออนุมัติ', n("SELECT COUNT(*) n FROM media WHERE status='pending'"), '/admin/media?status=pending'],
    ['เผยแพร่แล้ว', n("SELECT COUNT(*) n FROM media WHERE status='approved'"), '/admin/media?status=approved'],
    ['สมาชิก', n("SELECT COUNT(*) n FROM users WHERE role='member'"), '/admin/users'],
    ['พื้นที่สื่อ', v.fmtSize(n('SELECT COALESCE(SUM(size),0) n FROM media WHERE status<>\'rejected\'')), '/admin/storage']];
  const alerts = all('SELECT * FROM alerts ORDER BY id DESC LIMIT 30');
  send(req, res, 'ภาพรวม', html`<div class="stats">${stats.map(([k, val, href]) => html`<a class="card" href="${href}"><b>${val}</b>${k}</a>`)}</div>
${!req.user.totp_secret ? html`<p class="flash">ยังไม่ได้เปิด 2FA — <a href="/admin/security">ตั้งค่าตอนนี้</a></p>` : ''}
${!config.clamHost ? html`<p class="flash">ยังไม่ได้เชื่อมต่อตัวสแกนมัลแวร์ (CLAMD_HOST) ${config.requireScan ? 'จึงยังอนุมัติไฟล์ไม่ได้' : 'ไฟล์จะไม่ถูกสแกน'}</p>` : ''}
<h2>การแจ้งเตือน</h2>${button(req, '/admin/alerts/seen', 'ทำเครื่องหมายว่าอ่านแล้ว', 'link')}
${table(['เวลา', 'ประเภท', 'ข้อความ'], alerts.map((a) => html`<tr class="${a.seen ? '' : 'new'}"><td>${v.fmtDate(a.ts)}</td><td>${a.kind}</td><td>${a.message}</td></tr>`))}`);
});
post('/alerts/seen', (req, res) => { run('UPDATE alerts SET seen=1'); back(res, '/admin'); });

/* ---------- สื่อ ---------- */
r.get('/media', (req, res) => {
  const status = Object.hasOwn(v.STATUS, req.query.status) ? req.query.status : '';
  const q = text(req.query.q, 100);
  const where = ['1=1']; const args = [];
  if (status) { where.push('m.status=?'); args.push(status); }
  if (q) { where.push('instr(lower(m.title),lower(?))>0'); args.push(q); }
  const p = pageNo(req);
  const rows = all(`${MEDIA_SQL} WHERE ${where.join(' AND ')} ORDER BY m.created_at DESC LIMIT 26 OFFSET ?`, ...args, (p - 1) * 25);
  send(req, res, 'จัดการสื่อ', html`<nav class="chips"><a href="/admin/media">ทั้งหมด</a>${Object.entries(v.STATUS).map(([k, t]) => html`<a class="${k === status ? 'on' : ''}" href="/admin/media?status=${k}">${t}</a>`)}</nav>
<form class="filter" method="get"><input type="hidden" name="status" value="${status}"><input name="q" value="${q}" placeholder="ค้นหาชื่อสื่อ"><button class="btn">ค้นหา</button></form>
${table(['ชื่อ', 'ผู้อัปโหลด', 'สถานะ', 'การสแกน', 'ขนาด', 'วันที่'], rows.slice(0, 25).map((m) => html`<tr><td><a href="/admin/media/${m.id}">${m.title}</a></td><td>${m.username}</td><td>${v.STATUS[m.status]}</td><td>${v.SCAN[m.scan]}</td><td>${v.fmtSize(m.size)}</td><td>${v.fmtDate(m.created_at)}</td></tr>`))}
<p>${p > 1 ? html`<a href="?status=${status}&q=${q}&page=${p - 1}">◄ ก่อนหน้า</a> ` : ''}${rows.length > 25 ? html`<a href="?status=${status}&q=${q}&page=${p + 1}">ถัดไป ►</a>` : ''}</p>`);
});
const find = (req, res, next) => {
  req.media = get(`${MEDIA_SQL} WHERE m.id=?`, req.params.id);
  return req.media ? next() : res.status(404).send(view(req, 'ไม่พบสื่อ', html``));
};
r.get('/media/:id', find, (req, res) => {
  const m = req.media; const src = `/admin/media/${m.id}/file`;
  const exists = fs.existsSync(media.mediaPath(m.stored_name));
  send(req, res, m.title, html`
<p><b>${v.STATUS[m.status]}</b> · ${v.SCAN[m.scan]} · ${m.orig_name} · ${v.fmtSize(m.size)} · โดย ${m.username} ${m.note}</p>
${m.status === 'processing' ? html`<p class="flash">กำลังตรวจสอบไฟล์ รีเฟรชหน้านี้อีกครั้ง</p>` : ''}
${exists && m.status !== 'processing' && m.kind ? (m.kind === 'audio' ? html`<audio controls preload="metadata" src="${src}"></audio>` : html`<video controls preload="metadata" src="${src}"></video>`) : ''}
${exists && m.status !== 'processing' ? html`<div class="actions">
${m.status !== 'approved' ? html`<form class="inline" method="post" action="/admin/media/${m.id}/approve">${v.csrfField(req)}
${m.scan === 'too_large' && config.requireScan ? html`<label class="check"><input type="checkbox" name="override" value="1" required> ฉันตรวจไฟล์นี้เองแล้ว (ใหญ่เกินกว่าจะสแกน)</label>` : ''}<button class="btn">อนุมัติ</button></form>` : ''}
${m.status !== 'rejected' ? html`<form class="inline" method="post" action="/admin/media/${m.id}/reject">${v.csrfField(req)}<input name="note" placeholder="เหตุผล" maxlength="200"><button class="btn alt">ปฏิเสธ</button></form>` : ''}
${button(req, `/admin/media/${m.id}/rescan`, 'สแกนใหม่', 'btn alt')}</div>` : ''}
<form class="card form" method="post" action="/admin/media/${m.id}/edit">${v.csrfField(req)}${metaFields(m)}<button class="btn">บันทึกการแก้ไข</button></form>
${m.status !== 'processing' ? button(req, `/admin/media/${m.id}/delete`, 'ลบสื่อถาวร', 'btn danger-bg', 'ลบถาวร กู้คืนได้จากข้อมูลสำรองเท่านั้น ยืนยัน?') : ''}`);
});
r.get('/media/:id/file', find, (req, res) => sendMedia(req, res, req.media, false));
r.get('/media/:id/thumb', find, (req, res) => sendThumb(res, req.media));
post('/media/:id/approve', find, (req, res) => {
  const m = req.media; const to = `/admin/media/${m.id}`;
  if (m.status === 'processing' || !m.kind || !fs.existsSync(media.mediaPath(m.stored_name)) || !media.canApprove(m, req.body.override === '1')) return back(res, to, 'อนุมัติไม่ได้: ไฟล์ยังไม่ผ่านการตรวจสอบ');
  media.approve(m.id); sec.audit(req, 'media.approve', `${m.id} ${m.title} (${m.scan})`); back(res, to, 'อนุมัติแล้ว');
});
post('/media/:id/reject', find, (req, res) => {
  if (req.media.status !== 'processing') { run("UPDATE media SET status='rejected', note=?, auto_publish=0 WHERE id=?", text(req.body.note, 200), req.media.id); sec.audit(req, 'media.reject', req.media.id); }
  back(res, `/admin/media/${req.media.id}`, 'ปฏิเสธแล้ว');
});
post('/media/:id/rescan', find, (req, res) => {
  if (req.media.status !== 'processing' && fs.existsSync(media.mediaPath(req.media.stored_name))) {
    run("UPDATE media SET status='processing', scan='waiting', auto_publish=0 WHERE id=?", req.media.id);
    media.enqueue(req.media.id); sec.audit(req, 'media.rescan', req.media.id);
  }
  back(res, `/admin/media/${req.media.id}`, 'ส่งสแกนใหม่แล้ว');
});
post('/media/:id/edit', find, (req, res) => {
  const { data, error } = readMeta(req.body);
  if (!error) {
    run('UPDATE media SET title=?, description=?, category_id=?, credit_id=? WHERE id=?', data.title, data.description, data.category_id, creditId(data.credit_name, data.source_url), req.media.id);
    sec.audit(req, 'media.edit', req.media.id);
  }
  back(res, `/admin/media/${req.media.id}`, error || 'บันทึกแล้ว');
});
post('/media/:id/delete', find, async (req, res) => {
  if (req.media.status === 'processing') return back(res, `/admin/media/${req.media.id}`, 'รอให้ตรวจสอบเสร็จก่อน');
  run('DELETE FROM media WHERE id=?', req.media.id);
  await media.removeFiles(req.media);
  sec.audit(req, 'media.delete', `${req.media.id} ${req.media.title}`);
  back(res, '/admin/media', 'ลบแล้ว');
});

r.get('/upload', async (req, res) => {
  req.uploadPrefix = '/api/uploads';
  send(req, res, 'อัปโหลดและเผยแพร่', html`<p class="hint">เผยแพร่ทันทีเมื่อผ่านการตรวจไฟล์และสแกนมัลแวร์</p>${await uploadForm(req)}`);
});
r.use('/api/uploads', uploadApi({ autoPublish: true }));

/* ---------- สมาชิก ---------- */
r.get('/users', (req, res) => {
  const q = text(req.query.q, 100); const p = pageNo(req);
  const rows = all(`SELECT u.*, (SELECT COUNT(*) FROM media m WHERE m.user_id=u.id) files FROM users u WHERE role='member'
    AND (?='' OR instr(lower(username),lower(?))>0 OR instr(lower(email),lower(?))>0) ORDER BY id DESC LIMIT 26 OFFSET ?`, q, q, q, (p - 1) * 25);
  send(req, res, 'สมาชิก', html`<form class="filter"><input name="q" value="${q}" placeholder="ชื่อหรืออีเมล"><button class="btn">ค้นหา</button></form>
${table(['ชื่อ', 'อีเมล', 'ยืนยัน', 'ไฟล์', 'สมัครเมื่อ', 'จัดการ'], rows.slice(0, 25).map((u) => html`<tr><td>${u.username}</td><td>${u.email}</td><td>${u.verified ? '✓' : '✗'}</td><td>${u.files}</td><td>${v.fmtDate(u.created_at)}</td><td>
${!u.verified ? button(req, `/admin/users/${u.id}/verify`, 'ยืนยันให้', 'link') : ''}
${button(req, `/admin/users/${u.id}/${u.suspended ? 'unsuspend' : 'suspend'}`, u.suspended ? 'ปลดระงับ' : 'ระงับ', 'link danger', u.suspended ? '' : 'ระงับบัญชีนี้?')}</td></tr>`))}
<p>${p > 1 ? html`<a href="?q=${q}&page=${p - 1}">◄ ก่อนหน้า</a> ` : ''}${rows.length > 25 ? html`<a href="?q=${q}&page=${p + 1}">ถัดไป ►</a>` : ''}</p>`);
});
post('/users/:id/:action', (req, res) => {
  const u = get("SELECT * FROM users WHERE id=? AND role='member'", Number(req.params.id));
  const sql = { suspend: 'UPDATE users SET suspended=1 WHERE id=?', unsuspend: 'UPDATE users SET suspended=0 WHERE id=?', verify: 'UPDATE users SET verified=1 WHERE id=?' }[req.params.action];
  if (u && sql) {
    run(sql, u.id);
    if (req.params.action === 'suspend') run('DELETE FROM sessions WHERE user_id=?', u.id);
    sec.audit(req, `member.${req.params.action}`, u.username);
  }
  back(res, '/admin/users', 'บันทึกแล้ว');
});

/* ---------- เครดิต / หมวดหมู่ ---------- */
r.get('/credits', (req, res) => {
  const rows = all('SELECT k.*, (SELECT COUNT(*) FROM media m WHERE m.credit_id=k.id) files FROM credits k ORDER BY name LIMIT 500');
  send(req, res, 'เครดิตและแหล่งที่มา', html`<p class="hint">ถ้าแก้ชื่อและลิงก์ให้ตรงกับรายการอื่น ระบบจะรวมรายการให้</p>
${rows.length ? rows.map((k) => html`<div class="row card"><form method="post" action="/admin/credits/${k.id}">${v.csrfField(req)}<input name="name" value="${k.name}" required aria-label="ชื่อ"><input name="url" value="${k.url}" placeholder="ลิงก์ต้นฉบับ" aria-label="ลิงก์"><input name="note" value="${k.note}" placeholder="บันทึก" aria-label="บันทึก"><button class="btn">บันทึก</button></form><small>${k.files} ไฟล์</small>${!k.files ? button(req, `/admin/credits/${k.id}/delete`, 'ลบ', 'link danger') : ''}</div>`) : html`<p class="empty">ยังไม่มีเครดิต</p>`}`);
});
post('/credits/:id', (req, res) => {
  const id = Number(req.params.id); const name = text(req.body.name, 150); const url = cleanUrl(req.body.url); const note = text(req.body.note, 500);
  if (!name || url === null) return back(res, '/admin/credits', 'ข้อมูลไม่ถูกต้อง');
  const other = get('SELECT id FROM credits WHERE name=? AND url=? AND id<>?', name, url, id);
  if (other) { run('UPDATE media SET credit_id=? WHERE credit_id=?', other.id, id); run('DELETE FROM credits WHERE id=?', id); }
  else run('UPDATE credits SET name=?, url=?, note=? WHERE id=?', name, url, note, id);
  sec.audit(req, 'credit.save', name); back(res, '/admin/credits', 'บันทึกแล้ว');
});
post('/credits/:id/delete', (req, res) => {
  run('DELETE FROM credits WHERE id=? AND NOT EXISTS(SELECT 1 FROM media WHERE credit_id=credits.id)', Number(req.params.id));
  sec.audit(req, 'credit.delete', req.params.id); back(res, '/admin/credits');
});
r.get('/categories', (req, res) => send(req, res, 'หมวดหมู่', html`
<form class="filter" method="post">${v.csrfField(req)}<input name="name" placeholder="หมวดหมู่ใหม่" required maxlength="60"><button class="btn">เพิ่ม</button></form>
${all('SELECT * FROM categories ORDER BY id').map((c) => html`<div class="row card"><form method="post" action="/admin/categories/${c.id}">${v.csrfField(req)}<input name="name" value="${c.name}" required maxlength="60"><button class="btn">บันทึก</button></form>${button(req, `/admin/categories/${c.id}/delete`, 'ลบ', 'link danger', 'ลบหมวดหมู่นี้?')}</div>`)}`));
post('/categories', (req, res) => { const n = text(req.body.name, 60); if (n) { run('INSERT OR IGNORE INTO categories(name) VALUES(?)', n); sec.audit(req, 'category.add', n); } back(res, '/admin/categories'); });
post('/categories/:id', (req, res) => { const n = text(req.body.name, 60); if (n) { run('UPDATE OR IGNORE categories SET name=? WHERE id=?', n, Number(req.params.id)); sec.audit(req, 'category.edit', n); } back(res, '/admin/categories'); });
post('/categories/:id/delete', (req, res) => { run('DELETE FROM categories WHERE id=?', Number(req.params.id)); sec.audit(req, 'category.delete', req.params.id); back(res, '/admin/categories'); });

/* ---------- ประวัติ ---------- */
r.get('/logs', (req, res) => {
  const p = pageNo(req); const q = text(req.query.q, 100);
  const rows = all("SELECT * FROM audit WHERE ?='' OR instr(action,?)>0 OR instr(ifnull(actor,''),?)>0 OR instr(ifnull(ip,''),?)>0 ORDER BY id DESC LIMIT 51 OFFSET ?", q, q, q, q, (p - 1) * 50);
  send(req, res, 'ประวัติการใช้งาน', html`<form class="filter"><input name="q" value="${q}" placeholder="การกระทำ ผู้ใช้ หรือ IP"><button class="btn">กรอง</button></form>
${table(['เวลา', 'ผู้ใช้', 'IP', 'การกระทำ', 'รายละเอียด'], rows.slice(0, 50).map((a) => html`<tr><td>${v.fmtDate(a.ts)}</td><td>${a.actor || '-'}</td><td>${a.ip}</td><td>${a.action}</td><td>${a.detail}</td></tr>`))}
<p>${p > 1 ? html`<a href="?q=${q}&page=${p - 1}">◄ ใหม่กว่า</a> ` : ''}${rows.length > 50 ? html`<a href="?q=${q}&page=${p + 1}">เก่ากว่า ►</a>` : ''}</p>`);
});

/* ---------- พื้นที่และสำรองข้อมูล ---------- */
r.get('/storage', async (req, res) => {
  const disk = await freeBytes(config.dirs.data);
  const used = get('SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM media');
  const files = (await fsp.readdir(config.dirs.backups)).filter((f) => /^db-.*\.sqlite$/.test(f)).sort().reverse();
  send(req, res, 'พื้นที่จัดเก็บและสำรองข้อมูล', html`<div class="card"><p>ดิสก์: ใช้ไป ${v.fmtSize(disk.total - disk.free)} จาก ${v.fmtSize(disk.total)} (เหลือ ${v.fmtSize(disk.free)})</p>
<progress max="${disk.total}" value="${disk.total - disk.free}"></progress><p>สื่อ ${used.n} รายการ รวม ${v.fmtSize(used.s)}</p></div>
<p class="hint">ระบบสำรองอัตโนมัติวันละครั้งไปที่ ${config.dirs.backups} ควรตั้งให้เป็นดิสก์อื่น หรือคัดลอกออกนอกเซิร์ฟเวอร์</p>
${button(req, '/admin/backup', 'สำรองข้อมูลเดี๋ยวนี้')}
${table(['ไฟล์ฐานข้อมูล', 'ดาวน์โหลด (ยืนยันรหัสผ่าน)'], files.map((f) => html`<tr><td>${f}</td><td><form class="inline" method="post" action="/admin/backup/download">${v.csrfField(req)}<input type="hidden" name="file" value="${f}"><input type="password" name="password" required placeholder="รหัสผ่านแอดมิน"><button class="btn alt">ดาวน์โหลด</button></form></td></tr>`))}`);
});
post('/backup', async (req, res) => {
  try { const out = await backup(); sec.audit(req, 'backup.create', path.basename(out.dbFile)); back(res, '/admin/storage', `สำรองแล้ว (ไฟล์สื่อใหม่ ${out.copied})`); }
  catch (e) { sec.alert('backup', `สำรองข้อมูลไม่สำเร็จ: ${e.message}`); back(res, '/admin/storage', 'สำรองไม่สำเร็จ'); }
});
post('/backup/download', sec.limit('backup-dl', 10, 10 * 60_000), async (req, res) => {
  const f = String(req.body.file || '');
  if (!/^db-[\w-]+\.sqlite$/.test(f) || !await sec.verifyPassword(String(req.body.password || ''), req.user.password_hash)) return back(res, '/admin/storage', 'รหัสผ่านไม่ถูกต้อง');
  sec.audit(req, 'backup.download', f);
  res.download(path.join(config.dirs.backups, f), f, { dotfiles: 'allow' });
});

/* ---------- ความปลอดภัย / 2FA ---------- */
r.get('/security', async (req, res) => {
  let twofa;
  if (req.user.totp_secret) {
    twofa = html`<p>2FA เปิดอยู่ ✓</p><form class="form" method="post" action="/admin/2fa/disable">${v.csrfField(req)}<label>ยืนยันรหัสผ่านเพื่อปิด<input type="password" name="password" required></label><button class="btn danger-bg">ปิด 2FA</button></form>`;
  } else {
    const secret = sec.newTotpSecret();
    const uri = `otpauth://totp/${encodeURIComponent(`${setting('site_name')}:${req.user.username}`)}?secret=${secret}&issuer=${encodeURIComponent(setting('site_name'))}`;
    twofa = html`<p>สแกนด้วย Google Authenticator / Microsoft Authenticator แล้วกรอกรหัส 6 หลัก</p><img class="qr" alt="QR 2FA" src="${await QRCode.toDataURL(uri)}"><p><code>${secret}</code></p>
<form class="form" method="post" action="/admin/2fa/enable">${v.csrfField(req)}<input type="hidden" name="pending" value="${sec.encrypt(secret)}"><label>รหัส 6 หลัก<input name="code" required inputmode="numeric" pattern="[0-9]{6}"></label><button class="btn">เปิด 2FA</button></form>`;
  }
  const bans = all('SELECT * FROM bans WHERE until>? ORDER BY until DESC', Date.now());
  send(req, res, 'ความปลอดภัย', html`<h2>การยืนยันตัวตนสองชั้น (2FA)</h2><div class="card">${twofa}</div>
<h2>รหัสผ่าน</h2>${passwordForm(req)}
<h2>IP ที่ถูกบล็อก</h2>${table(['IP', 'เหตุผล', 'ถึง', ''], bans.map((b) => html`<tr><td>${b.ip}</td><td>${b.reason}</td><td>${v.fmtDate(b.until)}</td><td><form method="post" action="/admin/unban">${v.csrfField(req)}<input type="hidden" name="ip" value="${b.ip}"><button class="link">ปลดบล็อก</button></form></td></tr>`))}`);
});
post('/2fa/enable', (req, res) => {
  let secret;
  try { secret = sec.decrypt(String(req.body.pending)); } catch { return back(res, '/admin/security', 'ข้อมูลไม่ถูกต้อง'); }
  const counter = !req.user.totp_secret && sec.checkTotp(secret, req.body.code);
  if (!counter) return back(res, '/admin/security', 'รหัสไม่ถูกต้อง สแกน QR ใหม่แล้วลองอีกครั้ง');
  const codes = Array.from({ length: 8 }, () => sec.random(9));
  run('UPDATE users SET totp_secret=?, totp_last=?, recovery=? WHERE id=?', sec.encrypt(secret), counter, JSON.stringify(codes.map(sec.sha)), req.user.id);
  sec.audit(req, 'admin.2fa_enable');
  res.send(view(req, 'รหัสกู้คืน 2FA', html`<p>เก็บรหัสเหล่านี้ไว้ในที่ปลอดภัย ใช้ได้รหัสละครั้ง และจะไม่แสดงอีก</p><pre class="card">${codes.join('\n')}</pre><a class="btn" href="/admin">เสร็จสิ้น</a>`));
});
post('/2fa/disable', sec.limit('2fa-off', 5, 10 * 60_000), async (req, res) => {
  if (!await sec.verifyPassword(String(req.body.password || ''), req.user.password_hash)) return back(res, '/admin/security', 'รหัสผ่านไม่ถูกต้อง');
  run('UPDATE users SET totp_secret=NULL, recovery=NULL WHERE id=?', req.user.id);
  sec.audit(req, 'admin.2fa_disable'); sec.alert('2fa', 'มีการปิด 2FA ของแอดมิน'); back(res, '/admin/security', 'ปิด 2FA แล้ว');
});
post('/unban', (req, res) => { run('DELETE FROM bans WHERE ip=?', String(req.body.ip)); sec.audit(req, 'ip.unban', req.body.ip); back(res, '/admin/security'); });

/* ---------- ตั้งค่า ---------- */
r.get('/settings', (req, res) => send(req, res, 'ตั้งค่า', html`<form class="card form" method="post">${v.csrfField(req)}
<label>ชื่อเว็บไซต์<input name="site_name" value="${setting('site_name')}" required maxlength="60"></label>
<label>จำนวนสื่อต่อหน้า<input type="number" name="page_size" min="2" max="48" value="${setting('page_size')}"></label>
<label class="check"><input type="checkbox" name="registration_open" ${setting('registration_open') === '1' ? 'checked' : ''}> เปิดรับสมัครสมาชิก</label>
<label class="check"><input type="checkbox" name="uploads_open" ${setting('uploads_open') === '1' ? 'checked' : ''}> เปิดให้สมาชิกอัปโหลด</label>
<button class="btn">บันทึก</button></form>`));
post('/settings', (req, res) => {
  const values = { site_name: text(req.body.site_name, 60) || 'Media Vault', page_size: String(Math.min(48, Math.max(2, Math.floor(Number(req.body.page_size)) || 4))), registration_open: req.body.registration_open ? '1' : '0', uploads_open: req.body.uploads_open ? '1' : '0' };
  for (const [k, val] of Object.entries(values)) run('UPDATE settings SET value=? WHERE key=?', val, k);
  sec.audit(req, 'settings.save'); back(res, '/admin/settings', 'บันทึกแล้ว');
});

module.exports = r;
