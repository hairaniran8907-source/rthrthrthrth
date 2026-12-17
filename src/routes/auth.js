'use strict';
const express = require('express');
const config = require('../config');
const { get, run, setting } = require('../db');
const sec = require('../security');
const mail = require('../mail');
const v = require('../views');
const { html, page } = v;
const { text } = require('../common');

const r = express.Router();
const guard = [sec.limit('auth', 20, 10 * 60_000), sec.csrfProtect];
const EMAIL = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const validPassword = (p) => typeof p === 'string' && p.length >= 10 && p.length <= 200;

async function sendToken(user, kind, ttl) {
  const token = sec.random();
  run('DELETE FROM tokens WHERE user_id=? AND kind=?', user.id, kind);
  run('INSERT INTO tokens VALUES(?,?,?,?)', sec.sha(token), user.id, kind, Date.now() + ttl);
  const link = `${config.baseUrl}/${kind}?token=${token}`;
  const subject = kind === 'verify' ? 'ยืนยันอีเมล' : 'ตั้งรหัสผ่านใหม่';
  await mail.send(user.email, `${subject} - ${setting('site_name')}`, `กดลิงก์เพื่อ${subject}:\n${link}`)
    .catch((e) => sec.alert('mail', `ส่งอีเมลไม่สำเร็จ: ${e.message}`));
}
const takeToken = (token, kind) => get('SELECT * FROM tokens WHERE token_hash=? AND kind=? AND expires_at>?', sec.sha(String(token || '')), kind, Date.now());

const form = (req, title, fields, button, extra = '') => html`<h1>${title}</h1><form class="card form" method="post">${v.csrfField(req)}${v.honeypot}${fields}<button class="btn">${button}</button>${extra}</form>`;
const passwordField = (name, label) => html`<label>${label}<input type="password" name="${name}" required minlength="10" maxlength="200" autocomplete="new-password"></label>`;

const registerView = (req, error) => page(req, 'สมัครสมาชิก', form(req, 'สมัครสมาชิก', html`
<label>ชื่อผู้ใช้ (a-z 0-9 _ ยาว 3-30)<input name="username" required pattern="[A-Za-z0-9_]{3,30}" value="${req.body?.username}"></label>
<label>อีเมล<input type="email" name="email" required maxlength="200" value="${req.body?.email}"></label>
${passwordField('password', 'รหัสผ่าน (อย่างน้อย 10 ตัว)')}${v.turnstile()}`, 'สมัครสมาชิก'), { flash: error });

r.get('/register', (req, res) => res.send(registerView(req)));
r.post('/register', guard, async (req, res) => {
  const fail = (m) => res.status(400).send(registerView(req, m));
  if (setting('registration_open') !== '1') return fail('ขณะนี้ปิดรับสมัคร');
  if (!await sec.botCheck(req)) { sec.strike(req, 'bot', 5); return fail('ตรวจสอบว่าไม่ใช่บอทไม่ผ่าน'); }
  const username = text(req.body.username, 31);
  const email = text(req.body.email, 200).toLowerCase();
  if (!/^\w{3,30}$/.test(username) || !EMAIL.test(email) || !validPassword(req.body.password)) return fail('ข้อมูลไม่ถูกต้อง');
  if (get('SELECT 1 FROM users WHERE username=?', username)) return fail('ชื่อผู้ใช้นี้ถูกใช้แล้ว');
  const hash = await sec.hashPassword(req.body.password);
  // ไม่บอกว่าอีเมลมีอยู่แล้วหรือไม่
  if (!get('SELECT 1 FROM users WHERE email=?', email) && !get('SELECT 1 FROM users WHERE username=?', username)) {
    const id = Number(run('INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)', username, email, hash, Date.now()).lastInsertRowid);
    await sendToken({ id, email }, 'verify', 24 * 3600_000);
    sec.audit(req, 'member.register', username);
  }
  res.send(page(req, 'ตรวจสอบอีเมล', html`<p class="card">ถ้าอีเมลนี้ยังไม่เคยสมัคร เราได้ส่งลิงก์ยืนยันไปที่ ${email} แล้ว <a href="/login">เข้าสู่ระบบ</a></p>`));
});

r.get('/verify', (req, res) => {
  const t = takeToken(req.query.token, 'verify');
  if (t) { run('UPDATE users SET verified=1 WHERE id=?', t.user_id); run('DELETE FROM tokens WHERE token_hash=?', t.token_hash); }
  res.status(t ? 200 : 400).send(page(req, 'ยืนยันอีเมล', html`<p class="card">${t ? 'ยืนยันอีเมลเรียบร้อย' : 'ลิงก์ไม่ถูกต้องหรือหมดอายุ'} <a href="${req.user ? '/upload' : '/login'}">ดำเนินการต่อ</a></p>`));
});
r.post('/resend', guard, async (req, res) => {
  if (req.user && !req.user.verified && sec.hit(`resend:${req.user.id}`, 3, 3600_000)) await sendToken(req.user, 'verify', 24 * 3600_000);
  res.send(page(req, 'ส่งแล้ว', html`<p class="card">ส่งอีเมลยืนยันแล้ว กรุณาตรวจกล่องจดหมาย</p>`));
});

const loginView = (req, error) => page(req, 'เข้าสู่ระบบ', form(req, 'เข้าสู่ระบบ', html`
<label>ชื่อผู้ใช้หรืออีเมล<input name="login" required maxlength="200" autocomplete="username"></label>
<label>รหัสผ่าน<input type="password" name="password" required maxlength="200" autocomplete="current-password"></label>${v.turnstile()}`,
'เข้าสู่ระบบ', html`<a href="/forgot">ลืมรหัสผ่าน</a>`), { flash: error });
const DUMMY = sec.hashPassword(sec.random());

r.get('/login', (req, res) => res.send(loginView(req)));
r.post('/login', guard, async (req, res) => {
  const login = text(req.body.login, 200).toLowerCase();
  if (!sec.hit(`login:${login}`, 10, 15 * 60_000)) return res.status(429).send(loginView(req, 'ลองผิดหลายครั้งเกินไป รอ 15 นาที'));
  if (!await sec.botCheck(req)) return res.status(400).send(loginView(req, 'ตรวจสอบว่าไม่ใช่บอทไม่ผ่าน'));
  const u = get("SELECT * FROM users WHERE (username=? OR email=?) AND role='member'", login, login);
  const ok = await sec.verifyPassword(String(req.body.password || '').slice(0, 200), u ? u.password_hash : await DUMMY);
  if (!u || !ok || u.suspended) {
    sec.strike(req, 'เข้าสู่ระบบผิดพลาด', 3);
    sec.audit(req, 'member.login_fail', login);
    return res.status(401).send(loginView(req, u && ok ? 'บัญชีถูกระงับ' : 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง'));
  }
  sec.destroySession(req, res, 'member');
  sec.createSession(req, res, u.id, 'member');
  sec.audit({ ip: req.ip, user: u }, 'member.login');
  res.redirect(303, '/');
});
r.post('/logout', sec.csrfProtect, (req, res) => { sec.destroySession(req, res, 'member'); res.redirect(303, '/'); });

const forgotView = (req, msg) => page(req, 'ลืมรหัสผ่าน', form(req, 'ลืมรหัสผ่าน', html`<label>อีเมล<input type="email" name="email" required></label>${v.turnstile()}`, 'ส่งลิงก์'), { flash: msg });
r.get('/forgot', (req, res) => res.send(forgotView(req)));
r.post('/forgot', guard, async (req, res) => {
  const u = await sec.botCheck(req) && get("SELECT * FROM users WHERE email=? AND role='member'", text(req.body.email, 200));
  if (u && sec.hit(`forgot:${u.id}`, 3, 3600_000)) await sendToken(u, 'reset', 3600_000);
  res.send(forgotView(req, 'ถ้ามีบัญชีนี้ เราได้ส่งลิงก์ไปแล้ว'));
});
const resetView = (req, msg) => page(req, 'ตั้งรหัสผ่านใหม่', form(req, 'ตั้งรหัสผ่านใหม่', passwordField('password', 'รหัสผ่านใหม่'), 'บันทึก'), { flash: msg });
r.get('/reset', (req, res) => res.send(resetView(req)));
r.post('/reset', guard, async (req, res) => {
  const t = takeToken(req.query.token, 'reset');
  if (!t || !validPassword(req.body.password)) return res.status(400).send(resetView(req, 'ลิงก์หมดอายุหรือรหัสผ่านสั้นเกินไป'));
  run('DELETE FROM tokens WHERE token_hash=?', t.token_hash);
  run('UPDATE users SET password_hash=?, verified=1 WHERE id=?', await sec.hashPassword(req.body.password), t.user_id);
  run('DELETE FROM sessions WHERE user_id=?', t.user_id);
  res.redirect(303, '/login');
});

const accountView = (req, msg) => page(req, 'เปลี่ยนรหัสผ่าน', form(req, 'เปลี่ยนรหัสผ่าน', html`<label>รหัสผ่านเดิม<input type="password" name="current" required></label>${passwordField('password', 'รหัสผ่านใหม่')}`, 'บันทึก'), { flash: msg });
r.get('/account', (req, res) => (req.user ? res.send(accountView(req)) : res.redirect('/login')));
r.post('/account', guard, async (req, res) => {
  if (!req.user) return res.redirect(303, '/login');
  if (!validPassword(req.body.password) || !await sec.verifyPassword(String(req.body.current || ''), req.user.password_hash)) return res.status(400).send(accountView(req, 'รหัสผ่านเดิมไม่ถูกต้องหรือรหัสใหม่สั้นเกินไป'));
  run('UPDATE users SET password_hash=? WHERE id=?', await sec.hashPassword(req.body.password), req.user.id);
  run('DELETE FROM sessions WHERE user_id=?', req.user.id);
  sec.createSession(req, res, req.user.id, 'member');
  res.send(accountView(req, 'เปลี่ยนรหัสผ่านแล้ว'));
});

module.exports = r;
